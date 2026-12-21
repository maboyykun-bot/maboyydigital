"""Owner Auto Create and a separate worker for paid and VIP activations.

Settings hold safe job metadata and durable, one-way dispatch claims. A callback
ticket is the job ID, so replaying a Telegram button cannot create another job.
Magic links exist only in the worker's stack and are never saved or logged.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import html
import json
import re
import secrets
import time
from types import SimpleNamespace

from aiogram import F
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError
from aiogram.filters import Command
from aiogram.types import CopyTextButton, InlineKeyboardButton, InlineKeyboardMarkup

from am_service_client import BASE_URL, AMServiceClient, AMServiceConfig, AMServiceError, _magic_link


ADAPTER_VERSION = '17.76'
JOB_PREFIX = 'amservice.job.'
DUE_PREFIX = 'amservice.due.'
VIEW_PREFIX = 'amservice.view.'
WORK_SECONDS = 90
POLL_SECONDS = 5
MAIL_RETRY_SECONDS = 15
DISPLAY_RETRY_SECONDS = 5
DISPLAY_TIMEOUT_SECONDS = 10
MAX_MAIL_WATCH_SECONDS = 3600
TERMINAL = {'PREMIUM_ACTIVE', 'FAILED', 'UNKNOWN', 'ACCOUNT_CHANGED'}
SAFE_CODES = {
    'AUTH', 'CONFIG', 'DISABLED', 'RATE_LIMIT', 'UPSTREAM', 'HTTP', 'TIMEOUT',
    'DNS', 'TLS', 'NETWORK', 'JSON_INVALID', 'SCHEMA', 'REJECTED',
    'INVALID_EMAIL', 'INVALID_MAGIC_LINK', 'EMAIL_MISMATCH', 'RESPONSE_TOO_LARGE',
    'ENDPOINT_NOT_FOUND', 'QUOTA', 'ACCOUNT_CHANGED', 'MAILBOX_UNKNOWN',
    'MAILBOX_MISMATCH', 'MAIL_PROVIDER_DISABLED', 'SEND_UNKNOWN', 'VERIFY_UNKNOWN', 'UNCONFIRMED',
    'INBOX_UNAVAILABLE', 'MAIL_WAIT_EXPIRED', 'LOCAL_ERROR', 'JOB_BUDGET',
}


def _stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _status(value):
    return value if type(value) is int and 100 <= value <= 599 else 0


def _code(exc):
    value = getattr(exc, 'code', '')
    value = {'RATE_LIMITED': 'RATE_LIMIT', 'INVALID_JSON': 'JSON_INVALID',
             'BAD_REQUEST': 'REJECTED', 'NOT_FOUND': 'ENDPOINT_NOT_FOUND',
             'REDIRECT': 'HTTP', 'MISMATCH': 'EMAIL_MISMATCH'}.get(value, value)
    return value if value in SAFE_CODES else 'LOCAL_ERROR'


def _delay(exc, default=60):
    value = getattr(exc, 'retry_after', 0)
    return min(86400, max(5, value)) if type(value) is int and value else default


class Gateway:
    def __init__(self, host, config=None):
        self.host = host
        self.config = config if config is not None else AMServiceConfig.from_env()
        self.client = AMServiceClient(self.config)
        self._task = None
        self._views = {}  # Live handles; only owner/message bindings are persisted.
        self._rendered = {}
        self._display_retry = {}
        self._edit_only = set()
        self._publishing = set()
        self._started = set()
        self._view_tokens = {}
        self._permanent_targets = set()
        self._bot = None

    def fingerprint(self):
        values = [BASE_URL, self.config.api_key]
        return hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()

    def work_budget(self):
        # Mail creation and both service calls may each use their full timeout.
        return max(WORK_SECONDS, 3 * self.config.timeout_seconds + 30)

    def configured(self):
        return self.config.enabled and self.config.valid()

    @contextmanager
    def _connection(self, write=False):
        conn = self.host.db()
        try:
            if write:
                self.host.begin_immediate_retry(conn)
            yield conn
            if write:
                conn.commit()
        except Exception:
            if write:
                conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _load(conn, ident):
        row = conn.execute('SELECT value FROM settings WHERE key=?', (JOB_PREFIX + ident,)).fetchone()
        if not row:
            return None
        try:
            value = json.loads(row['value'])
        except (TypeError, ValueError):
            return None
        return value if isinstance(value, dict) and value.get('id') == ident else None

    @staticmethod
    def _save(conn, job):
        conn.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                     (JOB_PREFIX + job['id'], json.dumps(job, separators=(',', ':'))))
        key = DUE_PREFIX + job['id']
        if job['status'] not in TERMINAL:
            due = max(float(job.get('retry_at', 0)), float(job.get('lease_until', 0)))
            conn.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                         (key, str(due)))
        else:
            conn.execute('DELETE FROM settings WHERE key=?', (key,))

    def job(self, owner, ident):
        if not isinstance(ident, str) or not re.fullmatch('[0-9a-f]{16}', ident):
            return None
        with self._connection() as conn:
            job = self._load(conn, ident)
        return job if job and job['owner_id'] == int(owner) else None

    def _new(self, owner, ticket):
        with self._connection(True) as conn:
            job = self._load(conn, ticket)
            if job:
                return job if job['owner_id'] == int(owner) else None
            job = self._draft(owner, ticket)
            self._save(conn, job)
            return job

    def _draft(self, owner, ticket):
        provider = 'grabmail'
        job = dict(id=ticket, owner_id=int(owner), fingerprint=self.fingerprint(),
                   provider=provider, created_at=_stamp(), updated_at=_stamp(),
                   status='WAITING', stage='CREATE_MAILBOX', code='', http_status=0,
                   mailbox_id=0, mailbox_state='NEW', send_state='NEW', verify_state='NEW',
                   magic_sent_at='', retry_at=0, lease_token='', lease_until=0,
                   valid_until='', plan_name='', mail_checked_at='', mail_count=0,
                   mail_candidate_count=0, mail_checked_details=0, mail_scan_code='')
        return job

    def _lease(self, owner, ident):
        with self._connection(True) as conn:
            job = self._load(conn, ident)
            now = time.time()
            if (not job or job['owner_id'] != int(owner) or job['status'] in TERMINAL
                    or job['lease_until'] > now or job['retry_at'] > now):
                return None
            job.update(lease_token=secrets.token_hex(16), lease_until=now + self.work_budget() + 30)
            self._save(conn, job)
            return job

    def _change(self, job, **values):
        with self._connection(True) as conn:
            current = self._load(conn, job['id'])
            if not current or current['lease_token'] != job['lease_token']:
                raise RuntimeError('Lease expired')
            current.update(values, updated_at=_stamp())
            self._save(conn, current)
            return current

    def _release(self, job):
        with self._connection(True) as conn:
            current = self._load(conn, job['id'])
            if current and current['lease_token'] == job['lease_token']:
                current.update(lease_token='', lease_until=0)
                self._save(conn, current)

    async def _create_mailbox(self, job):
        return await self.host.temp_mail_create_account(job['owner_id'], provider=job['provider'])

    async def _inbox(self, job):
        return await self.host.temp_mail_fetch_inbox(job['owner_id'], job['mailbox_id'])

    async def _read(self, job, ident):
        return await self.host.temp_mail_read_message(job['owner_id'], job['mailbox_id'], ident)

    def _mailbox(self, job):
        row = self.host.temp_mail_owned_row(job['owner_id'], job['mailbox_id'])
        provider = self.host.temp_mail_row_provider(row)
        if (int(row.get('owner_id', 0)) != job['owner_id'] or provider != job['provider']
                or not isinstance(row.get('address'), str) or '@' not in row['address']):
            raise ValueError('MAILBOX_MISMATCH')
        return row

    def _recover(self, job, *, code='LOCAL_ERROR', read_status=0):
        """A committed dispatch claim is never changed back to NEW on restart."""
        if job['mailbox_state'] == 'CLAIMED':
            return self._change(job, mailbox_state='UNKNOWN', status='UNKNOWN',
                                stage='MAILBOX_UNKNOWN', code='MAILBOX_UNKNOWN', retry_at=0)
        if job['verify_state'] == 'CLAIMED':
            return self._change(job, verify_state='UNKNOWN', status='UNKNOWN',
                                stage='VERIFY_UNKNOWN', code='VERIFY_UNKNOWN', retry_at=0)
        if job['send_state'] == 'CLAIMED':
            return self._change(job, send_state='UNKNOWN', status='WAITING',
                                stage='WAITING_MAIL', code='SEND_UNKNOWN', retry_at=time.time() + MAIL_RETRY_SECONDS)
        if code == 'INBOX_UNAVAILABLE':
            delay = MAIL_RETRY_SECONDS
            if read_status == 429:
                until = getattr(self.host, '_TEMP_MAIL_GRABMAIL_RATE_UNTIL', 0)
                if type(until) in {int, float}:
                    delay = max(delay, min(3600, int(until - time.monotonic()) + 1))
            return self._change(job, status='WAITING', stage='WAITING_MAIL', code=code,
                                mail_checked_at=_stamp(), mail_scan_code='READ_UNAVAILABLE',
                                mail_read_http=_status(read_status), retry_at=time.time() + delay)
        return self._change(job, status='WAITING', code=code, retry_at=time.time() + 60)

    def _reserve(self, job, email):
        return self.host._reserve_tool_provider_request(
            job['owner_id'], 'POST', target_email=email,
            correlation_id='amservice:' + job['id'], count_account=True)

    def _finish(self, request, status, http_status):
        # A metering write failure must not discard already committed evidence.
        try:
            self.host._finish_tool_provider_request(request, status, _status(http_status))
        except Exception:
            pass

    def _candidate(self, message, job, email, *, detail=False):
        if not isinstance(message, dict):
            return False
        sender = message.get('from')
        sender = sender.get('address', '') if isinstance(sender, dict) else ''
        if not isinstance(sender, str) or sender.count('@') != 1:
            return False
        local, domain = sender.strip().lower().rsplit('@', 1)
        # Firebase may put its Google bounce envelope in the provider's From
        # field. This exact host is accepted only with the mailbox/time checks
        # below and an Alight action URL validated before a verification claim.
        trusted = domain in {'alight-creative.firebaseapp.com', 'firebaseapp.bounces.google.com'} or any(
            domain == value or domain.endswith('.' + value)
            for value in ('alightcreative.com', 'alightmotion.com'))
        if not local or not trusted:
            return False
        try:
            recipients = self.host.temp_mail_recipient_addresses(message)
            if recipients and email not in recipients:
                return False
            if detail and not recipients:
                binding = message.get('mailbox')
                if (not isinstance(binding, dict) or binding.get('id') != job['mailbox_id']
                        or binding.get('owner_id') != job['owner_id']
                        or str(message.get('address', '')).strip().lower() != email):
                    return False
            sent = datetime.fromisoformat(job['magic_sent_at'].replace('Z', '+00:00'))
            received = datetime.fromisoformat(str(message.get('createdAt', '')).replace('Z', '+00:00'))
            if sent.tzinfo is None:
                sent = sent.replace(tzinfo=timezone.utc)
            if received.tzinfo is None:
                received = received.replace(tzinfo=timezone.utc)
            age = (received - sent).total_seconds()
            return age >= -120 and received.timestamp() <= time.time() + 300
        except Exception:
            return False

    async def _find_link(self, job, email):
        """Use the existing mailbox APIs/extractor with strict AM ownership checks."""
        inbox = await self._inbox(job)
        binding = inbox.get('mailbox') if isinstance(inbox, dict) else None
        if (not isinstance(binding, dict) or binding.get('id') != job['mailbox_id']
                or binding.get('owner_id') != job['owner_id']
                or str(inbox.get('address', '')).strip().lower() != email):
            self._change(job, mail_checked_at=_stamp(), mail_scan_code='INBOX_MISMATCH')
            return ''
        messages = inbox.get('messages', [])
        if not isinstance(messages, list):
            self._change(job, mail_checked_at=_stamp(), mail_scan_code='INBOX_INVALID')
            return ''
        # Store only bounded counts and reason codes, never mail bodies, sender
        # addresses or magic links. HTTP 200 from send-link is not inbox proof.
        diagnostics = dict(mail_checked_at=_stamp(), mail_count=len(messages[:30]),
                           mail_candidate_count=0, mail_checked_details=0,
                           mail_read_http=0,
                           mail_scan_code='EMPTY' if not messages else 'NO_MATCH')
        checked = set()
        for item in messages[:30]:
            if not self._candidate(item, job, email):
                continue
            ident = item.get('id')
            if not self.host.temp_mail_provider_id(ident) or ident in checked:
                continue
            checked.add(ident)
            if len(checked) > 10:
                break
            diagnostics['mail_candidate_count'] += 1
            try:
                message = await self._read(job, ident)
                diagnostics['mail_checked_details'] += 1
                if not self._candidate(message, job, email, detail=True):
                    diagnostics['mail_scan_code'] = 'DETAIL_MISMATCH'
                    continue
                link = self.host.auto_am_extract_magic_link(message)
                if link:
                    # The shared legacy extractor also recognizes other Firebase
                    # projects. The new service only accepts its canonical Alight
                    # URL contract, so reject unrelated links before any POST claim.
                    try:
                        link = _magic_link(link)
                    except AMServiceError:
                        diagnostics['mail_scan_code'] = 'UNTRUSTED_LINK'
                        continue
                    diagnostics['mail_scan_code'] = 'LINK_FOUND'
                    self._change(job, **diagnostics)
                    return link
            except ValueError:
                diagnostics['mail_scan_code'] = 'NO_LINK'
                continue
            except self.host.TempMailError as exc:
                diagnostics['mail_scan_code'] = 'DETAIL_UNAVAILABLE'
                if exc.status not in {404, 409, 422, 502}:
                    self._change(job, **diagnostics)
                    raise
        self._change(job, **diagnostics)
        return ''

    async def _post(self, job, email, *, link=None, deadline=None):
        verify = link is not None
        state = 'verify_state' if verify else 'send_state'
        # Slow mail APIs must not consume a service POST's configured timeout.
        # No quota reservation or dispatch claim exists when this work defers.
        if deadline is not None and deadline - time.monotonic() < self.config.timeout_seconds + 2:
            return self._change(job, status='WAITING', code='JOB_BUDGET',
                                stage='WAITING_MAIL' if verify else 'SEND_LINK',
                                retry_at=time.time() + POLL_SECONDS)
        request = self._reserve(job, email)
        if not request:
            return self._change(job, status='WAITING', code='QUOTA', retry_at=time.time() + 60)
        changes = {state: 'CLAIMED', 'status': 'RUNNING', 'code': '', 'cause_code': '',
                   'stage': 'VERIFYING' if verify else 'SENDING_LINK', 'http_status': 0,
                   'http_stage': 'verify-link' if verify else 'send-link'}
        if not verify:
            changes['magic_sent_at'] = _stamp()
        try:
            job = self._change(job, **changes)
        except Exception:
            self._finish(request, 'failed', 0)
            raise
        try:
            if verify:
                result = await self.client.verify_link(email, link)
            else:
                result = await self.client.send_link(email)
        except asyncio.CancelledError:
            self._finish(request, 'unknown', 0)
            raise
        except Exception as exc:
            uncertain = not isinstance(exc, AMServiceError) or exc.uncertain
            code = _code(exc)
            http_status = _status(getattr(exc, 'http_status', 0))
            self._finish(request, 'unknown' if uncertain else 'failed', http_status)
            if uncertain:
                return self._change(job, **{state: 'UNKNOWN'}, status='UNKNOWN' if verify else 'WAITING',
                                    stage='VERIFY_UNKNOWN' if verify else 'WAITING_MAIL',
                                    code='VERIFY_UNKNOWN' if verify else 'SEND_UNKNOWN', http_status=http_status,
                                    cause_code=code,
                                    retry_at=0 if verify else time.time() + MAIL_RETRY_SECONDS)
            if code == 'RATE_LIMIT':
                return self._change(job, **{state: 'NEW'}, status='WAITING', code=code,
                                    cause_code=code, http_status=http_status, retry_at=time.time() + _delay(exc))
            return self._change(job, **{state: 'FAILED'}, status='FAILED', code=code,
                                cause_code=code, http_status=http_status, retry_at=0)
        http_status = _status(result.get('http_status'))
        if verify:
            active = result.get('status') == 'PREMIUM_ACTIVE'
            until = result.get('valid_until')
            try:
                expires = datetime.fromisoformat(until.replace('Z', '+00:00'))
                active = active and expires.tzinfo is not None and expires > datetime.now(timezone.utc)
            except (AttributeError, TypeError, ValueError):
                active = False
            self._finish(request, 'success' if active else 'unknown', http_status)
            plan = result.get('plan_name')
            plan = plan if (isinstance(plan, str) and len(plan) <= 120
                            and not any(ord(c) < 32 for c in plan)
                            and not any(value in plan for value in ('://', '@', '<', '>', self.config.api_key))) else ''
            return self._change(job, verify_state='DONE' if active else 'UNKNOWN',
                                status='PREMIUM_ACTIVE' if active else 'UNKNOWN',
                                stage='COMPLETE' if active else 'VERIFY_UNKNOWN',
                                code='' if active else 'UNCONFIRMED', cause_code='', http_status=http_status,
                                valid_until=until if active else '', plan_name=plan if active else '', retry_at=0)
        accepted = result.get('accepted')
        self._finish(request, 'success' if accepted is True else 'failed' if accepted is False else 'unknown', http_status)
        return self._change(job, send_state='DONE' if accepted is True else 'FAILED' if accepted is False else 'UNKNOWN',
                            status='FAILED' if accepted is False else 'WAITING', stage='WAITING_MAIL',
                            code='REJECTED' if accepted is False else '' if accepted is True else 'SEND_UNKNOWN',
                            cause_code='', http_status=http_status,
                            retry_at=0 if accepted is False else time.time() + MAIL_RETRY_SECONDS)

    async def _run(self, job, call, deadline=None):
        if not self.configured():
            return self._change(job, status='WAITING', code='DISABLED' if not self.config.enabled else 'CONFIG',
                                retry_at=time.time() + 60)
        if job['fingerprint'] != self.fingerprint():
            return self._change(job, status='ACCOUNT_CHANGED', code='ACCOUNT_CHANGED', retry_at=0)
        if not self.host.TEMPMAIL_ENABLED:
            return self._change(job, status='WAITING', code='DISABLED', retry_at=time.time() + 60)
        if any(job[field] == 'CLAIMED' for field in ('mailbox_state', 'send_state', 'verify_state')):
            job = self._recover(job)
            if job['status'] in TERMINAL:
                return job
        if job['provider'] != 'grabmail':
            # An unstarted draft can adopt the fixed provider. A bound/claimed
            # mailbox remains intact and is never replaced or used for new work.
            if not job['mailbox_id'] and job['mailbox_state'] == 'NEW':
                job = self._change(job, provider='grabmail')
            else:
                return self._change(job, status='UNKNOWN', code='MAIL_PROVIDER_DISABLED', retry_at=0)
        if getattr(self.client, 'config', self.config) != self.config:
            await self.client.close()
            self.client = AMServiceClient(self.config)
        if not job['mailbox_id']:
            allowed, _ = self.host.tools_quota_can_process(
                job['owner_id'], correlation_id='amservice:' + job['id'])
            if not allowed:
                return self._change(job, status='WAITING', code='QUOTA', retry_at=time.time() + 60)
            job = self._change(job, mailbox_state='CLAIMED', status='RUNNING', stage='CREATE_MAILBOX')
            mailbox = await self._create_mailbox(job)
            job = self._change(job, mailbox_id=int(mailbox['id']), mailbox_state='DONE')
        try:
            mailbox = self._mailbox(job)
        except Exception:
            return self._change(job, status='UNKNOWN', code='MAILBOX_MISMATCH', retry_at=0)
        email = mailbox['address'].strip().lower()
        if job['send_state'] == 'NEW':
            job = await self._post(job, email, deadline=deadline)
            if job['send_state'] == 'NEW' or job['status'] in TERMINAL:
                return job
        if job['verify_state'] != 'NEW':
            return job
        try:
            sent = datetime.fromisoformat(job['magic_sent_at'].replace('Z', '+00:00'))
            expired = (datetime.now(timezone.utc) - sent).total_seconds() > MAX_MAIL_WATCH_SECONDS
        except (ValueError, TypeError):
            expired = True
        if expired:
            return self._change(job, status='UNKNOWN', code='MAIL_WAIT_EXPIRED', retry_at=0)
        link = await self._find_link(job, email)
        if not link:
            # A recovered, readable inbox clears an earlier read/budget error;
            # retain send ambiguity because a mailbox scan cannot prove a POST.
            return self._change(job, stage='WAITING_MAIL', status='WAITING',
                                code='SEND_UNKNOWN' if job['send_state'] == 'UNKNOWN' else '',
                                cause_code=job.get('cause_code', '') if job['send_state'] == 'UNKNOWN' else '',
                                retry_at=time.time() + MAIL_RETRY_SECONDS)
        return await self._post(job, email, link=link, deadline=deadline)

    async def process(self, owner, ident, call=None):
        job = self._lease(owner, ident)
        if not job:
            return self.job(owner, ident)
        try:
            budget = self.work_budget()
            return await asyncio.wait_for(self._run(job, call, time.monotonic() + budget), budget)
        except asyncio.CancelledError:
            try:
                self._recover(self.job(owner, ident))
            except Exception:
                pass
            raise
        except Exception as exc:
            latest = self.job(owner, ident)
            if latest['status'] not in TERMINAL:
                return self._recover(latest,
                    code='INBOX_UNAVAILABLE' if latest['send_state'] in {'DONE', 'UNKNOWN'} else 'LOCAL_ERROR',
                    read_status=_status(getattr(exc, 'status', 0)))
            return latest
        finally:
            self._release(job)

    @staticmethod
    def _keyboard(rows):
        return InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text=text, callback_data=data) for text, data in row] for row in rows])

    async def menu(self, call, state=None):
        # The provider chooser includes manual activation, which needs no Temp
        # Mail. Mailbox creation/resume remains behind temp_mail_require_owner.
        if not self.host.is_owner(call.from_user.id):
            return await self.host.deny_owner_callback(call)
        if not await self.host.tools_vip_public_guard(call):
            return
        await self.host.safe_callback_notice(call)
        if state is not None:
            await state.set_state(None)
        status = 'Konfigurasi tersedia' if self.configured() else 'DISABLED' if not self.config.enabled else 'CONFIG'
        text = ('⚡ <b>am-api-service.vercel.app</b>\n\nStatus: <b>' + status + '</b>\n'
                'Auto Create membuat email melalui Grabmail. Manual memakai email Anda sendiri.\n'
                'Premium hanya ditampilkan setelah bukti aktivasi dan masa berlaku terkonfirmasi.\n\n'
                'Paket Free: 50 request API/hari, dipakai bersama oleh API key yang sama. '
                'Satu aktivasi biasanya memakai 2 request (kirim + verifikasi), bukan 50 akun/hari.')
        if not self.host.TEMPMAIL_ENABLED:
            text += '\n\nAuto Create memerlukan Temp Mail aktif. Aktivasi Manual tetap tersedia.'
        controls = [[('✉️ Aktivasi Manual • Email Sendiri', 'amman:menu')]]
        if self.configured() and self.host.TEMPMAIL_ENABLED:
            controls.append([('⚡ Buat AM Pro', 'amnew:new:' + secrets.token_hex(8))])
        controls.append([('📋 Riwayat Aktivasi', 'amnew:history:1')])
        controls.append([('⬅️ Owner Tools', 'tools:home')])
        return await self.host.safe_edit_or_answer(call, text, reply_markup=self._keyboard(controls), parse_mode='HTML')

    async def history(self, call, page=1, state=None):
        if not self.host.is_owner(call.from_user.id):
            return await self.host.deny_owner_callback(call)
        if not await self.host.tools_vip_public_guard(call):
            return
        await self.host.safe_callback_notice(call)
        if state is not None:
            await state.set_state(None)
        if type(page) is not int or page < 1:
            return await self.host.safe_callback_notice(call, 'Halaman riwayat tidak valid.', show_alert=True)
        owner = int(call.from_user.id)
        jobs = []
        with self._connection() as conn:
            rows = conn.execute('SELECT key FROM settings WHERE key LIKE ? ORDER BY rowid DESC',
                                (JOB_PREFIX + '%',)).fetchall()
            for row in rows:
                ident = row['key'][len(JOB_PREFIX):]
                if not re.fullmatch('[0-9a-f]{16}', ident):
                    continue
                job = self._load(conn, ident)
                if (job and type(job.get('owner_id')) is int and job['owner_id'] == owner
                        and job.get('status') in TERMINAL | {'WAITING', 'RUNNING'}):
                    jobs.append(job)
        pages = max(1, (len(jobs) + 4) // 5)
        page = min(page, pages)
        text = '📋 <b>RIWAYAT AUTO CREATE AM</b>\n\nHalaman ' + str(page) + '/' + str(pages)
        if not jobs:
            text += '\nBelum ada proses tersimpan.'
        controls = [[('📋 ' + job['id'] + ' • ' + job['status'], 'amnew:view:' + job['id'])]
                    for job in jobs[(page - 1) * 5:page * 5]]
        nav = []
        if page > 1:
            nav.append(('⬅️ Sebelumnya', 'amnew:history:' + str(page - 1)))
        if page < pages:
            nav.append(('Berikutnya ➡️', 'amnew:history:' + str(page + 1)))
        if nav:
            controls.append(nav)
        controls.append([('📧 Riwayat Aktivasi Manual', 'amman:history')])
        controls.append([('⬅️ AM Auto Create', 'amnew:menu')])
        return await self.host.safe_edit_or_answer(call, text, reply_markup=self._keyboard(controls), parse_mode='HTML')

    async def _show_start(self, owner, ident):
        """Acknowledge the click in-place without another message or API action."""
        key = (owner, ident)
        job = self.job(owner, ident)
        call = self._views.get(key)
        if (call is None or job is None or job['status'] in TERMINAL
                or key in self._started or key in self._publishing):
            return False
        self._started.add(key)
        self._publishing.add(key)
        try:
            return await asyncio.wait_for(self._deliver(call,
                '⏳ <b>Membuat AM Pro…</b>\n\nProses berjalan otomatis. Hasil akhir akan mengganti pesan ini.',
                self._keyboard([]), edit_only=True), DISPLAY_TIMEOUT_SECONDS)
        except asyncio.CancelledError:
            raise
        except Exception:
            return False
        finally:
            self._publishing.discard(key)

    def _success_view(self, job, mailbox):
        """Export only the requested email/public inbox, never login credentials."""
        expiry = self.host.format_wib_datetime(job['valid_until'], compact=True)
        lines = ['<b>✅ APPLY PREMIUM SUKSES</b>', '', 'AM Pro • API Baru',
                 '🕒 Diperiksa: ' + html.escape(self.host.format_wib_datetime(job['updated_at'], compact=True))]
        rows = []
        if mailbox is not None:
            email = mailbox['address'].strip().lower()
            lines.extend(['', '📧 <code>' + html.escape(email) + '</code>'])
            rows.append([InlineKeyboardButton(text='📋 Salin Email', copy_text=CopyTextButton(text=email))])
        lines.append('Email sudah diverifikasi dan aktivasi Premium berhasil menurut provider.')
        if job.get('plan_name'):
            lines.append('Paket provider: ' + html.escape(job['plan_name']))
        lines.append('Berlaku sampai: <b>' + html.escape(expiry) + '</b>')
        if mailbox is not None and mailbox.get('state') == 'ready':
            rows.insert(0, [InlineKeyboardButton(text='📥 Received Mail',
                         callback_data='tm:inbox:' + str(mailbox['id']) + ':1')])
            inbox_url = ''
            try:
                inbox_url = self.host.temp_mail_web_inbox_url(mailbox)
            except self.host.TempMailError:
                pass
            if inbox_url:
                lines.append(self.host.temp_mail_inbox_link_text(mailbox))
                rows.append([
                    InlineKeyboardButton(text='🔗 Buka Kotak Masuk', url=inbox_url),
                    InlineKeyboardButton(text='📋 Salin Link Inbox', copy_text=CopyTextButton(text=inbox_url)),
                ])
                # CopyTextButton accepts at most 256 UTF-16 units. Optional
                # presentation fields must never prevent copying the inbox.
                shared = 'AM Pro\nEmail: ' + email + '\nBerlaku: ' + expiry + '\nInbox: ' + inbox_url
                if len(shared.encode('utf-16-le')) // 2 > 256:
                    shared = 'AM Pro\nEmail: ' + email + '\nInbox: ' + inbox_url
                if len(shared.encode('utf-16-le')) // 2 <= 256:
                    rows.append([InlineKeyboardButton(text='📤 Salin untuk Dibagikan',
                                 copy_text=CopyTextButton(text=shared))])
            else:
                lines.append('\nLink inbox publik tidak tersedia untuk email ini. '
                             'Gunakan Received Mail melalui akun owner; tautan bot owner tidak dapat dibagikan sebagai akses inbox publik.')
        else:
            lines.append('\nInbox belum tersedia. Data aktivasi tetap tersimpan.')
        if self.configured() and self.host.TEMPMAIL_ENABLED:
            rows.append([InlineKeyboardButton(text='⚡ Aktivasi Baru', callback_data='amnew:new:' + secrets.token_hex(8))])
        rows.append([InlineKeyboardButton(text='⬅️ AM Auto Create', callback_data='amnew:menu')])
        return '\n'.join(lines), InlineKeyboardMarkup(inline_keyboard=rows)

    async def _deliver(self, call, text, markup, *, edit_only=False):
        if not edit_only:
            return await self.host.safe_edit_or_answer(call, text, reply_markup=markup, parse_mode='HTML')
        # A previous fallback-send timeout may already have sent a message.
        # Repeating only the known original edit is idempotent and never sends
        # another copy of private account details after an uncertain fallback.
        edit = getattr(getattr(call, 'message', None), 'edit_text', None)
        if not callable(edit):
            return False
        try:
            await edit(text, reply_markup=markup, parse_mode='HTML')
            return True
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            detail = str(exc).lower()
            if 'message is not modified' in detail:
                return True
            if isinstance(exc, TelegramForbiddenError) or (isinstance(exc, TelegramBadRequest) and any(
                    value in detail for value in ('message to edit not found', "message can't be edited", 'chat not found'))):
                self._permanent_targets.add((call.from_user.id, call.message.message_id))
            return False

    async def render(self, call, job, *, edit_only=False):
        # Recheck durable, actor-scoped evidence before exporting a saved result.
        if not self.host.is_owner(call.from_user.id):
            return await self.host.deny_owner_callback(call)
        if not await self.host.tools_vip_public_guard(call):
            return
        job = self.job(call.from_user.id, job['id'])
        if job is None:
            return await self.host.safe_callback_notice(call, 'Job tidak ditemukan.', show_alert=True)
        if job['status'] == 'PREMIUM_ACTIVE':
            try:
                until = datetime.fromisoformat(job['valid_until'].replace('Z', '+00:00'))
                confirmed = job['verify_state'] == 'DONE' and until.tzinfo is not None
            except (AttributeError, KeyError, TypeError, ValueError):
                confirmed = False
            if not confirmed:
                job = dict(job, status='UNKNOWN', code='UNCONFIRMED')
        labels = {'PREMIUM_ACTIVE': '✅ PREMIUM ACTIVE', 'WAITING': '⏳ Menunggu',
                  'RUNNING': '⏳ Diproses', 'UNKNOWN': '⚠️ Hasil belum terkonfirmasi',
                  'FAILED': '❌ Belum berhasil', 'ACCOUNT_CHANGED': '⚠️ Konfigurasi akun berubah'}
        text = '⚡ <b>AM AUTO CREATE</b>\n\nJob: <code>' + job['id'] + '</code>\n'
        text += 'Status: <b>' + labels.get(job['status'], 'Menunggu') + '</b>\n'
        stages = {'CREATE_MAILBOX': 'Membuat email', 'SEND_LINK': 'Menyiapkan pengiriman link',
                  'SENDING_LINK': 'Mengirim Magic Link', 'WAITING_MAIL': 'Menunggu email Magic Link',
                  'VERIFYING': 'Memverifikasi Magic Link', 'COMPLETE': 'Selesai',
                  'MAILBOX_UNKNOWN': 'Pembuatan email perlu diperiksa',
                  'VERIFY_UNKNOWN': 'Hasil verifikasi perlu diperiksa'}
        text += 'Tahap: ' + stages.get(job['stage'], 'Memeriksa job') + '\n'
        mailbox = None
        if job['mailbox_id']:
            try:
                mailbox = self._mailbox(job)
                text += 'Email: <code>' + html.escape(mailbox['address']) + '</code>\n'
            except Exception:
                pass
        if job['status'] == 'PREMIUM_ACTIVE':
            text, markup = self._success_view(job, mailbox)
            return await self._deliver(call, text, markup, edit_only=edit_only)
        notes = {'QUOTA': 'Kuota akun per jam habis. Pemeriksaan dijadwalkan kembali.',
                 'SEND_UNKNOWN': 'Pengiriman belum pasti. Bot hanya memeriksa inbox; pengiriman tidak diulang.',
                 'VERIFY_UNKNOWN': 'Verifikasi sudah dikirim. Hasil belum pasti; verifikasi tidak diulang.',
                 'UNCONFIRMED': 'Respons belum membuktikan premium aktif dan masa berlaku.',
                 'MAILBOX_UNKNOWN': 'Pembuatan email belum pasti. Email pengganti tidak dibuat otomatis.',
                 'ACCOUNT_CHANGED': 'Job disimpan memakai konfigurasi sebelumnya. Periksa hasil pada akun lama.',
                 'MAIL_PROVIDER_DISABLED': 'Otomatisasi kini hanya menggunakan Grabmail. Job dan mailbox lama tetap tersimpan; buka Received Mail untuk memeriksanya.',
                 'JOB_BUDGET': 'Pemeriksaan email memerlukan waktu tambahan. Bot melanjutkan job ini sebentar lagi.',
                 'MAIL_WAIT_EXPIRED': 'Batas pemeriksaan inbox tercapai. Periksa email dan hasil provider secara manual.',
                 'INBOX_UNAVAILABLE': 'Inbox belum dapat dibaca. Bot akan mencoba membaca lagi tanpa mengulang pengiriman link.'}
        if job['code']:
            text += '\n' + notes.get(job['code'], 'Kode: ' + job['code'])
        cause = job.get('cause_code')
        if isinstance(cause, str) and cause in SAFE_CODES:
            text += '\nPenyebab: ' + cause
        if _status(job.get('http_status')):
            http_stage = job.get('http_stage')
            if http_stage not in {'send-link', 'verify-link'}:
                http_stage = 'verify-link' if job.get('verify_state') != 'NEW' else 'send-link'
            text += '\nHTTP ' + http_stage + ': ' + str(job['http_status'])
        if job['stage'] == 'WAITING_MAIL' and job['status'] not in TERMINAL:
            scans = {'EMPTY': 'Inbox berhasil diperiksa; belum ada email masuk.',
                     'NO_MATCH': 'Email masuk belum cocok dengan pengirim, penerima, atau waktu aktivasi.',
                     'NO_LINK': 'Email kandidat belum berisi satu Magic Link yang valid.',
                     'UNTRUSTED_LINK': 'Link email belum cocok dengan domain aktivasi Alight yang diizinkan.',
                     'DETAIL_MISMATCH': 'Identitas detail email tidak cocok; link tidak digunakan.',
                     'DETAIL_UNAVAILABLE': 'Detail email belum dapat dibaca; pemeriksaan akan diulang.',
                     'INBOX_MISMATCH': 'Identitas inbox tidak cocok; link tidak digunakan.',
                     'INBOX_INVALID': 'Format daftar email belum valid.',
                     'READ_UNAVAILABLE': 'Pembacaan inbox belum berhasil; bot mencoba lagi otomatis.',
                     'LINK_FOUND': 'Magic Link ditemukan; verifikasi menunggu giliran.'}
            scan_code = job.get('mail_scan_code', '')
            if scan_code in scans:
                text += '\n\n' + scans[scan_code]
            if scan_code == 'READ_UNAVAILABLE' and _status(job.get('mail_read_http')):
                text += '\nHTTP inbox: ' + str(job['mail_read_http'])
            checked_at = job.get('mail_checked_at', '')
            try:
                checked = datetime.fromisoformat(checked_at.replace('Z', '+00:00'))
                if checked.tzinfo is not None:
                    text += '\nInbox terakhir diperiksa: ' + self.host.format_wib_datetime(
                        checked, seconds=True, compact=True)
            except (ValueError, AttributeError):
                pass
            text += '\nBot melanjutkan otomatis; hasil akhir akan memperbarui pesan ini.'
            try:
                sent = datetime.fromisoformat(job['magic_sent_at'].replace('Z', '+00:00'))
                remaining = max(0, MAX_MAIL_WATCH_SECONDS - (datetime.now(timezone.utc) - sent).total_seconds())
                text += '\nBatas tunggu email: ' + str(max(1, int((remaining + 59) // 60))) + ' menit lagi.'
            except (KeyError, TypeError, ValueError):
                pass
            if job.get('send_state') == 'DONE':
                text += '\nHTTP send-link hanya membuktikan permintaan diterima API; bukan email sudah sampai.'
        controls = [[('⬅️ AM Auto Create', 'amnew:menu')]]
        if mailbox is not None and mailbox.get('state') == 'ready':
            controls.insert(0, [('📬 Inbox Email', 'tm:inbox:' + str(mailbox['id']) + ':1')])
        return await self._deliver(call, text, self._keyboard(controls), edit_only=edit_only)

    @staticmethod
    def _signature(job):
        return (job['status'], job['stage'], job['code'], job['valid_until'],
                job.get('http_status'), job.get('cause_code'), job.get('mail_scan_code'),
                job.get('mail_count'), job.get('mail_read_http'), job.get('mail_checked_at', '')[:16])

    def _bind_view(self, owner, ident, call):
        message = getattr(call, 'message', None)
        chat = getattr(message, 'chat', None)
        message_id = getattr(message, 'message_id', 0)
        if (not chat or str(chat.type) != 'private' or chat.id != owner
                or type(message_id) is not int or message_id <= 0):
            return
        key = (owner, ident)
        token = secrets.token_hex(8)
        self._view_tokens[key] = token
        self._rendered.pop(key, None)
        value = json.dumps(dict(owner_id=owner, message_id=message_id, token=token), separators=(',', ':'))
        with self._connection(True) as conn:
            conn.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                         (VIEW_PREFIX + ident, value))

    def _forget_view(self, key, *, token=None):
        if token is not None and self._view_tokens.get(key) != token:
            return
        with self._connection(True) as conn:
            conn.execute('DELETE FROM settings WHERE key=?', (VIEW_PREFIX + key[1],))
        self._views.pop(key, None)
        self._view_tokens.pop(key, None)
        self._display_retry.pop(key, None)
        self._edit_only.discard(key)
        self._started.discard(key)

    def _restore_views(self):
        if not callable(getattr(self._bot, 'edit_message_text', None)) or len(self._views) >= 64:
            return
        known = [VIEW_PREFIX + key[1] for key in self._views]
        excluded = ' AND key NOT IN (' + ','.join('?' for _ in known) + ')' if known else ''
        with self._connection() as conn:
            rows = conn.execute('SELECT key,value FROM settings WHERE key LIKE ?' + excluded +
                                ' ORDER BY rowid LIMIT ?', [VIEW_PREFIX + '%', *known, min(16, 64 - len(self._views))]).fetchall()
        for row in rows:
            ident = row['key'][len(VIEW_PREFIX):]
            try:
                value = json.loads(row['value'])
                owner, message_id, token = value['owner_id'], value['message_id'], value['token']
                if (type(owner) is not int or type(message_id) is not int or message_id <= 0
                        or not isinstance(token, str) or not re.fullmatch('[0-9a-f]{16}', token)
                        or not self.host.is_owner(owner) or not self.job(owner, ident)):
                    raise ValueError
            except (ValueError, TypeError, KeyError):
                with self._connection(True) as conn:
                    conn.execute('DELETE FROM settings WHERE key=?', (row['key'],))
                continue
            async def edit(text, *, _owner=owner, _message=message_id, **options):
                return await self._bot.edit_message_text(chat_id=_owner, message_id=_message, text=text, **options)
            async def answer(*args, **kwargs):
                return False
            key = (owner, ident)
            self._views[key] = SimpleNamespace(from_user=SimpleNamespace(id=owner), data='amnew:view:' + ident,
                answer=answer, bot=self._bot, message=SimpleNamespace(chat=SimpleNamespace(id=owner, type='private'),
                    message_id=message_id, edit_text=edit))
            self._view_tokens[key] = token
            self._edit_only.add(key)

    async def _publish(self, owner, ident, *, force=False, terminal_only=True):
        key = (owner, ident)
        call = self._views.get(key)
        current = self.job(owner, ident)
        if call is None or current is None or key in self._publishing:
            return False
        if terminal_only and current['status'] not in TERMINAL:
            return False
        signature = self._signature(current)
        token = self._view_tokens.get(key)
        if not force and (self._rendered.get(key) == signature or self._display_retry.get(key, 0) > time.monotonic()):
            return False
        self._publishing.add(key)
        try:
            try:
                delivered = await asyncio.wait_for(
                    self.render(call, current, edit_only=key in self._edit_only), DISPLAY_TIMEOUT_SECONDS)
            except asyncio.CancelledError:
                self._edit_only.add(key)
                self._display_retry[key] = time.monotonic() + DISPLAY_RETRY_SECONDS
                raise
            except Exception:
                delivered = False
        finally:
            self._publishing.discard(key)
        if delivered:
            if self._view_tokens.get(key) == token:
                self._rendered[key] = signature
                self._display_retry.pop(key, None)
                if current['status'] in TERMINAL:
                    self._forget_view(key, token=token)
        else:
            if (owner, getattr(call.message, 'message_id', 0)) in self._permanent_targets:
                self._forget_view(key, token=token)
                return False
            self._edit_only.add(key)
            self._display_retry[key] = time.monotonic() + DISPLAY_RETRY_SECONDS
        return bool(delivered)

    async def _flush_views(self):
        # Terminal jobs leave the API work queue before Telegram succeeds.
        # Keep their explicit, process-local views retryable independently.
        attempted = 0
        for key in list(self._views):
            current = self.job(*key)
            if not current:
                continue
            if current['status'] not in TERMINAL:
                continue
            if key in self._publishing or self._rendered.get(key) == self._signature(current) or self._display_retry.get(key, 0) > time.monotonic():
                continue
            await self._publish(*key)
            # Rotate failed targets and use one bounded Telegram attempt per
            # loop so stale/slow messages cannot starve inbox processing.
            if key in self._views:
                self._views[key] = self._views.pop(key)
            attempted += 1
            if attempted >= 1:
                break

    async def callback(self, call, state=None):
        if call.data == 'amnew:menu':
            return await self.menu(call, state)
        history = re.fullmatch(r'amnew:history:([1-9][0-9]{0,5})', str(call.data or ''))
        if history:
            return await self.history(call, int(history[1]), state)
        if not self.host.is_owner(call.from_user.id):
            return await self.host.deny_owner_callback(call)
        if not await self.host.tools_vip_public_guard(call):
            return
        if state is not None:
            await state.set_state(None)
        match = re.fullmatch(r'amnew:(new|view|resume):([0-9a-f]{16})', str(call.data or ''))
        if not match:
            return await self.host.safe_callback_notice(call, 'Tombol tidak valid.', show_alert=True)
        action, ident = match.groups()
        if action != 'view' and not await self.host.temp_mail_require_owner(call):
            return
        owner = int(call.from_user.id)
        try:
            job = self.job(owner, ident)
            if not job and action == 'new' and self.configured():
                job = self._new(owner, ident)
            if not job:
                return await self.host.safe_callback_notice(call, 'Job tidak ditemukan atau konfigurasi belum siap.', show_alert=True)
            key = (owner, ident)
            if action == 'view' or (key not in self._views and self._rendered.get(key) != self._signature(job)):
                self._views[key] = call
                self._bind_view(owner, ident, call)
            if len(self._views) > 64:
                oldest = next(iter(self._views))
                self._views.pop(oldest, None)
                self._rendered.pop(oldest, None)
                self._display_retry.pop(oldest, None)
                self._edit_only.discard(oldest)
                self._view_tokens.pop(oldest, None)
                self._started.discard(oldest)
            await self.host.safe_callback_notice(call,
                'Proses dimulai; hasil akhir ditampilkan otomatis.' if action != 'view' else 'Membuka riwayat aktivasi...')
            if action != 'view':
                await self._show_start(owner, ident)
                await self.process(owner, ident, call)
            return await self._publish(owner, ident, force=action == 'view', terminal_only=action != 'view')
        except asyncio.CancelledError:
            raise
        except Exception:
            return await self.host.safe_callback_notice(call, 'Job tetap disimpan. Buka kembali AM Auto Create untuk memeriksa.', show_alert=True)

    async def tick(self, bot=None):
        self._restore_views()
        # Ordered next-attempt keys keep a leased/slow job from starving others.
        with self._connection() as conn:
            rows = conn.execute('SELECT key FROM settings WHERE key LIKE ? AND CAST(value AS REAL)<=? '
                                'ORDER BY CAST(value AS REAL),key LIMIT 5', (DUE_PREFIX + '%', time.time())).fetchall()
        for row in rows:
            ident = row['key'][len(DUE_PREFIX):]
            with self._connection() as conn:
                job = self._load(conn, ident)
            if not job or not self.host.is_owner(job['owner_id']):
                # A stale key or a revoked owner must not occupy the queue head.
                # Preserve the job itself for an authorized owner's later view.
                with self._connection(True) as conn:
                    conn.execute('DELETE FROM settings WHERE key=?', (row['key'],))
                continue
            owner = job['owner_id']
            call = self._views.get((owner, ident))
            await self.process(owner, ident, call)
            break  # At most one worker budget; stale metadata above is cheap.
        await self._flush_views()

    async def start(self, bot):
        if self._task is not None and not self._task.done():
            return []
        self._bot = bot
        self._restore_views()
        async def worker():
            while True:
                try:
                    await self.tick(bot)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
                await asyncio.sleep(POLL_SECONDS)
        self._task = asyncio.create_task(worker(), name='am_service_jobs')
        return [self._task]

    async def close(self):
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._views.clear()
        self._rendered.clear()
        self._display_retry.clear()
        self._edit_only.clear()
        self._publishing.clear()
        self._started.clear()
        self._view_tokens.clear()
        self._permanent_targets.clear()
        self._bot = None
        await self.client.close()


class PaidGateway(Gateway):
    """Private worker only. Never register this instance with the owner router."""

    def bind(self, conn, purchase):
        # Called under the payment lock. The random address is committed before
        # even the first Grabmail read. A restart always probes the same inbox.
        job = self._draft(self.host.ADMIN_ID, purchase['id'])
        job.update(address='mb' + secrets.token_hex(16) + '@grabmail.io',
                   order_id=purchase['order_id'], buyer=purchase['user_id'])
        self._save(conn, job)

    @staticmethod
    def _load(conn, ident):
        row = conn.execute("SELECT job,order_id,user_id FROM tools_am_once WHERE id=?", (ident,)).fetchone()
        if row and row['job']:
            job = json.loads(row['job'])
            if (job['id'] == ident and job['order_id'] == row['order_id']
                    and job['buyer'] == row['user_id'] and job['provider'] == 'grabmail'):
                return job
            raise ValueError('JOB_MISMATCH')

    def _save(self, conn, job):
        # The original owner job queue cannot discover or dispatch these jobs.
        job['plan_name'] = ''
        changed = conn.execute("""UPDATE tools_am_once SET job=?,updated_at=?
            WHERE id=? AND order_id IS ? AND user_id=? AND state IN ('PROCESSING','VERIFYING')
            AND refund_idr=0 AND ((order_id IS NOT NULL AND payment_status='paid')
              OR (order_id IS NULL AND method='VIP' AND payment_status='included' AND total_idr=0))""",
            (json.dumps(job, separators=(',', ':')), time.time(), job['id'],
             job['order_id'], job['buyer'])).rowcount
        if changed != 1:
            raise ValueError('INACTIVE_PURCHASE')
        if job['code'] in {'AUTH', 'QUOTA', 'RATE_LIMIT', 'ENDPOINT_NOT_FOUND', 'LOCAL_ERROR',
                           'INBOX_UNAVAILABLE', 'SEND_UNKNOWN', 'VERIFY_UNKNOWN', 'UNCONFIRMED',
                           'HTTP', 'ACCOUNT_CHANGED', 'MAILBOX_MISMATCH', 'MAIL_WAIT_EXPIRED'}:
            until = max(time.time() + 60, job['retry_at'])
            previous = float(self.host.get_setting('tools_am_once_pause_until', '0', conn=conn))
            self.host.set_setting('tools_am_once_pause_until', max(until, previous), conn=conn)

    def _change(self, job, **values):
        # Retry only the local write, never the provider operation.
        persist = super()._change
        return self.host.db_retry(lambda: persist(job, **values))

    def _mailbox(self, job):
        address = job['address']
        # VIP has no invoice. Use a stable, job-local mailbox binding.
        mailbox_id = job['order_id'] or (int(job['id'], 16) + 1)
        if (not re.fullmatch(r'mb[a-f0-9]{32}@grabmail\.io', address)
                or job['mailbox_id'] not in (0, mailbox_id)):
            raise ValueError('MAILBOX_MISMATCH')
        return dict(provider='grabmail', address=address, provider_account_id=address.split('@')[0],
                    id=mailbox_id, owner_id=job['owner_id'], state='ready')

    async def _create_mailbox(self, job):
        mailbox = self._mailbox(job)
        status, data = await self.host.temp_mail_grabmail_http('mailbox', mailbox['address'], limit=1)
        if not 200 <= status < 300:
            raise self.host.temp_mail_response_error(status)
        items, _ = self.host.temp_mail_grabmail_validate_inbox(data, mailbox, limit=1)
        if items or data['count']:
            raise self.host.TempMailError('MAILBOX_MISMATCH', status=409)
        return mailbox

    async def _inbox(self, job):
        return await self.host.temp_mail_grabmail_inbox_locked(self._mailbox(job), 1)

    async def _read(self, job, ident):
        return await self.host.temp_mail_grabmail_read_locked(self._mailbox(job), ident)

    def _recover(self, job, *, code='LOCAL_ERROR', read_status=0):
        if job['mailbox_state'] == 'CLAIMED' and job['send_state'] == 'NEW':
            if read_status in (400, 404, 409, 410, 422):
                return self._change(job, mailbox_state='FAILED', status='FAILED',
                                    code='MAILBOX_MISMATCH', retry_at=0)
            # Only an idempotent GET is repeated, never an activation POST.
            delay = max(MAIL_RETRY_SECONDS, self.host._TEMP_MAIL_GRABMAIL_RATE_UNTIL - time.monotonic())
            return self._change(job, mailbox_state='NEW', status='WAITING', code='INBOX_UNAVAILABLE',
                                retry_at=time.time() + delay)
        return super()._recover(job, code=code, read_status=read_status)

    async def _post(self, job, email, *, link=None, deadline=None):
        result = await super()._post(job, email, link=link, deadline=deadline)
        # HTTP request timeouts and conflicts are not conclusive rejections.
        if result['status'] == 'FAILED' and result['http_status'] in (408, 409, 425, 499):
            return self._change(result, status='UNKNOWN', code='UNCONFIRMED')
        return result

    def _success_view(self, job, mailbox):
        if (job['status'] != 'PREMIUM_ACTIVE' or job['verify_state'] != 'DONE'
                or mailbox != self._mailbox(job)):
            raise ValueError('UNCONFIRMED')
        email = mailbox['address']
        inbox = self.host.temp_mail_web_inbox_url(mailbox)
        expires = datetime.fromisoformat(job['valid_until'].replace('Z', '+00:00'))
        months = ('Januari Februari Maret April Mei Juni Juli Agustus September Oktober November Desember').split()
        local = expires.astimezone(self.host.JAKARTA_TZ)
        expiry = f'{local.day} {months[local.month-1]} {local.year}'
        title = '🎬 ALIGHT MOTION PREMIUM'
        text = ('✅ <b>AKTIVASI AM BERHASIL</b>\n\n<b>' + title + '</b>\n\n📧 Email: <code>'
                + html.escape(email) + '</code>\n👑 Status: Premium Aktif\n📅 Berlaku sampai: ' + expiry
                + '\n\n🔗 Link Inbox:\n' + html.escape(inbox)
                + '\n\nEmail berhasil diverifikasi dan aktivasi Premium berhasil.\n\n'
                '⚠️ Jaga link inbox karena siapa pun yang memilikinya dapat membaca email yang masuk.')
        shared = f'{title}\n\n📧 Email: {email}\n📅 Berlaku sampai: {expiry}\n🔗 Inbox: {inbox}'
        if len(shared.encode('utf-16-le')) > 512:
            shared = f'AM Pro\nEmail: {email}\nInbox: {inbox}'
        rows = []
        for label, value in [('📋 Salin Email', email), ('🔗 Buka Kotak Masuk', None),
                             ('📋 Salin Link Inbox', inbox), ('📤 Salin untuk Dibagikan', shared)]:
            if value is None:
                rows.append([InlineKeyboardButton(text=label, url=inbox)])
            elif len(value.encode('utf-16-le')) <= 512:
                rows.append([InlineKeyboardButton(text=label, copy_text=CopyTextButton(text=value))])
        rows.extend([[InlineKeyboardButton(text='⚡ Aktivasi Lagi', callback_data='amonce:buy')],
                     [InlineKeyboardButton(text='⬅️ Kembali', callback_data='utools:home')]])
        return text, InlineKeyboardMarkup(inline_keyboard=rows)


def register(router, gateway):
    router.callback_query.register(gateway.callback, F.data.startswith('amnew:'))

    async def command(message, state=None):
        async def answer(text='', **kwargs):
            if text:
                await message.answer(text)
        call = SimpleNamespace(from_user=message.from_user, message=message,
                               data='amnew:menu', id='', answer=answer)
        await gateway.menu(call, state)

    router.message.register(command, Command('amautocreate', 'amnew'))
    return gateway
