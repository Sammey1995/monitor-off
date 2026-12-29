"""monitor_off.py - turn the monitors off after 3 minutes without keyboard/mouse input.

Samuel's rule (Nov 29, 2026): when Muse is in control of the PC, the screens
stay off until Samuel takes over with the keyboard or mouse. If the keyboard
or mouse has not been used in the last three minutes, the monitors turn off.

Runs in Samuel's interactive session (Task Scheduler task "MuseMonitorOff",
at logon, so it starts at every boot/login). Polls the system-wide idle time
(time since the last keyboard/mouse input in this session) every 5 seconds;
at 180 seconds idle it broadcasts the Windows monitor-power-off command.
Moving the mouse or pressing a key wakes the screens normally (Windows
behavior) and resets the idle clock. Standard library only.

v2 (Dec 2, 2026) - panel-reviewed fix (muse-ai-panel, unanimous 4/4,
record: monitor-off-fix-panel-2026-12-02.md). v1 kept a one-shot off_sent
flag: it survived hibernation, so after a wake Windows turned the physical
displays back on while the script believed they were already off, and it
never re-sent the command until the next real input + idle cycle (seen live
Dec 2, 2026: last off 15:53, PC woke ~21:02 with Samuel idle for hours and
the screens stayed on). v2 replaces the flag with a last-send timestamp and
RE-SENDS the off command every 30 seconds for as long as the idle condition
holds - it detects nothing and assumes nothing, so every desync path heals
itself within 30 seconds. A wall-clock gap (suspend/resume or a clock step
in either direction) acts only as an accelerator: it makes the next re-send
due immediately after a one-poll grace so display topology can settle. The
broadcast uses SendMessageTimeoutW (SMTO_ABORTIFHUNG, 2 s) so a hung
receiver can never stall the loop, and the result is logged distinctly.

v2.1 (Dec 2, 2026) - panel-reviewed startup hardening (muse-ai-panel,
unanimous 4/4, record: monitor-restart-race-panel-2026-12-02.md). During
the v2 deploy, a back-to-back Task Scheduler /end + /run raced the
singleton mutex: the new instance saw ERROR_ALREADY_EXISTS and exited
SILENTLY (v2 returned without logging on that path), the old instance
then finished dying, and no monitor_off was left running. v2.1 makes
mutex acquisition a bounded poll-retry (close the contended handle,
retry 1/second, 30 s monotonic ceiling, retry only on
ERROR_ALREADY_EXISTS), logs every startup outcome so no exit path is
silent, exits nonzero only when the budget is exhausted, and starts the
started-line with pid + version. It also fixes a startup false
positive: v2 seeded prev_wall at process start, so the first poll
always logged a spurious "gap detected (-5s)"; prev_wall now starts as
None and the first poll only establishes the baseline. The negative-gap
branch gets a -2 s deadband and its own log line (a backward clock step
is not a resume). Idle detection, the 180 s threshold, and the 30 s
re-send are unchanged from v2.

v2.2 - stands down while Muse has a fresh work mark. Muse's existing work
mark already means "Muse is working on this PC", and the Reddit scroll
runner stamps that same mark while it runs. When the displays turn off,
Chrome reports the runner's page as hidden, preventing it from earning
anything. monitor_off therefore skips monitor-off broadcasts while a fresh
mark exists, for any Muse work. The user explicitly accepts that the mark
does not distinguish the runner's work from other Muse work. Parsing fails
closed, and the existing 12-minute freshness convention ensures a crashed
worker's leftover mark eventually ages out and normal monitors-off behavior
resumes automatically.

v2.3 (Dec 15, 2026) - mechanism A: the stand-down is narrowed to work that
was EXPLICITLY stamped. Samuel found the screens held on all evening by
background SSH alone and directed the narrowing the same night. The problem
a naive source check runs into: the activity watcher overwrites the shared
mark with its own source ("activity-watcher") roughly a minute after any
explicit stamp, whenever it observes activity (verified live Dec 15,
2026: an explicit test stamp was relabeled within ~93 s). The on-disk
source therefore flips back and forth during exactly the common case the
stand-down exists for - a grind running alongside other Muse work - and
a source-only check would blank the screens mid-grind. So the memory of
"an explicit stamp was seen recently" cannot live in the mark itself.
Instead monitor_off keeps that memory in its OWN state file beside the
log: whenever it observes a fresh mark whose source is not
"activity-watcher", it records that mark's epoch (persisted, so a script
restart does not drop a live hold). The stand-down then holds iff BOTH
the current mark is fresh (any source - v2.2 semantics, unchanged) AND
the remembered explicit epoch is at most 720 s old, the same 12-minute
freshness convention every other consumer of the mark uses. The watcher,
the mark format, and every hibernation consumer are untouched: a fresh
watcher-only mark still blocks hibernation exactly as before, it just no
longer holds the DISPLAYS on once no explicit stamp has been seen for
12 minutes. State parsing fails closed the same way mark parsing does -
a corrupt or missing state file means "no explicit stamp remembered",
never the reverse.

v2.4 (Dec 18, 2026, FIX-232, Samuel approved: "only tasks that actually
need the display hold it on") - display OPT-IN. v2.3 held for ANY explicit
stamp, so headless SSH work re-marking every <=5 min kept the screens on
for hours while Samuel was away (seen live Dec 18, idle ~2.3 h). Now a
stamp is remembered only when it is fresh, non-watcher, AND carries
"display": true (strict JSON true; missing/false/mistyped = no hold, so
every legacy writer defaults to screens-off). The memory uses NEW state
keys so a v2.3 explicit-stamp memory can never carry a hold across the
deploy. mark-muse-work.sh --display is the opt-in; hibernation consumers
are untouched - any fresh mark still blocks hibernation.
Samuel's same-evening addition: a display task must also turn the
monitors BACK ON (they are usually already off when it starts), keep
them on until no longer needed, then off again. So entering the hold
broadcasts SC_MONITORPOWER on (-1; no synthetic mouse/keyboard input,
which would falsely reset Samuel's idle sensor and block hibernation),
and the hold ends either on an explicit --display-done stamp
(display_release:true, newer than the display stamp) or by the 720 s
expiry - after which the normal idle path re-sends off at once. A plain
display:false stamp does NOT release: a concurrent headless task
re-marking must not blank a GUI task's screens.

v2.5 (Dec 18, 2026, FIX-247 Bug B) - a resume/clock-step gap also resets
the monitors-ON memory. v2.4's gap branches reset the off timer but not
on_sent_for_hold, so a display hold live across hibernation never
re-broadcast SC_MONITORPOWER on after resume: the log believed the hold
was served while Samuel sat at black screens (seen live Dec 18, 19:01).
Physical display state is unknown after any gap, in both directions, so
both memories reset and whichever broadcast the current state calls for
is re-sent - the same re-send-don't-detect principle as v2.
"""
import json
import ctypes
import os
import sys
import time
from ctypes import wintypes

VERSION = "v2.5"
# Tuning constants, grouped here so the behavior described in the header
# can be re-tuned in one place: WORK_MARK_FRESH_SECONDS mirrors the
# 12-minute freshness convention every other consumer of the work mark
# uses, IDLE_LIMIT_SECONDS is Samuel's 3-minute rule, and
# RESEND_EVERY_SECONDS is the v2 self-healing re-send cadence (see the
# header for why re-sending, not detecting, is the desync fix).
# EXPLICIT_MARK_FRESH_SECONDS is deliberately the same 720 s: the v2.3
# explicit-stamp memory is a freshness judgement about the same mark, so
# it uses the same window rather than inventing a second convention.
# GAP_THRESHOLD_SECONDS: a wall-clock jump bigger than this between
# polls means the process was suspended (or the clock stepped), so the
# physical display state is unknown and both broadcast memories reset.
# 15 s is 3 missed polls - large enough that ordinary scheduling delays
# never trip it, small enough that a real resume is caught on the first
# poll after it. GAP_NEGATIVE_THRESHOLD_SECONDS gives -2 s of slack so
# sub-second clock jitter is ignored while any real backward step still
# resets. MUTEX_RETRY_* and SEND_TIMEOUT_MS are the bounds behind the
# v2/v2.1 header notes: the mutex retry rides out a restart race
# without ever blocking forever, and a hung broadcast receiver gets
# 2 s, never more, so it cannot stall the 5 s poll loop.
WORK_MARK_PATH = r"C:\Users\Samuel\AI\Agents\Muse\Tools\muse-cycle\muse_work.json"
WORK_MARK_FRESH_SECONDS = 720
EXPLICIT_MARK_FRESH_SECONDS = 720
WATCHER_SOURCE = "activity-watcher"
STATE_PATH = r"C:\Users\Samuel\AI\Agents\Muse\Tools\muse-cycle\monitor_off_state.json"
IDLE_LIMIT_SECONDS = 180
CHECK_EVERY_SECONDS = 5
RESEND_EVERY_SECONDS = 30
GAP_THRESHOLD_SECONDS = 15
GAP_NEGATIVE_THRESHOLD_SECONDS = -2
MUTEX_RETRY_BUDGET_SECONDS = 30
MUTEX_RETRY_INTERVAL_SECONDS = 1
SEND_TIMEOUT_MS = 2000
LOG_PATH = r"C:\Users\Samuel\AI\Agents\Muse\Tools\muse-cycle\monitor_off.log"

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

HWND_BROADCAST = 0xFFFF
WM_SYSCOMMAND = 0x0112
SC_MONITORPOWER = 0xF170
MONITOR_OFF = 2
MONITOR_ON = -1  # SC_MONITORPOWER on; see v2.4 header (no synthetic input)
SMTO_ABORTIFHUNG = 0x0002
ERROR_ALREADY_EXISTS = 183


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


# 0147-0001: full restype/argtypes for every Win32 call below. WHY: ctypes
# defaults undeclared functions to 32-bit C int return and int-converted
# arguments, so a 64-bit mutex HANDLE from CreateMutexW (or a pointer-sized
# SendMessageTimeoutW result) could truncate silently -- the same class as
# the hibernate_watcher GetTickCount64 truncation. Handles usually fit in
# 32 bits today, which is exactly why this would fail only rarely and
# unreproducibly (a "mutex failed" or wrong-handle CloseHandle with no
# pattern). use_last_error=True above plus these declarations means
# ctypes.get_last_error() in acquire_mutex reads the error this call set.
# SendMessageTimeoutW's lpdwResult is PDWORD_PTR, NOT PDWORD: the old
# wintypes.DWORD() buffer was 4 bytes for an 8-byte write on 64-bit.
# WHY these aliases (Batch43-C, real Windows crash 08:35 CST Dec 20 2026):
# ctypes.wintypes has no LRESULT on Python 3.13, so naming it killed the
# module at import -- worse than the truncation 0147 fixed. LRESULT is a
# signed pointer-sized int (c_ssize_t) and DWORD_PTR unsigned pointer-sized
# (c_size_t) by Win32 definition; prefer wintypes if a future Python adds
# them, otherwise define them exactly. Never assume a wintypes alias exists.
LRESULT = getattr(wintypes, 'LRESULT', ctypes.c_ssize_t)
DWORD_PTR = getattr(wintypes, 'DWORD_PTR', ctypes.c_size_t)
user32.GetLastInputInfo.restype = wintypes.BOOL
user32.GetLastInputInfo.argtypes = [ctypes.POINTER(LASTINPUTINFO)]
user32.SendMessageTimeoutW.restype = LRESULT
user32.SendMessageTimeoutW.argtypes = [
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
    wintypes.UINT, wintypes.UINT, ctypes.POINTER(DWORD_PTR)]
kernel32.GetTickCount.restype = wintypes.DWORD
kernel32.GetTickCount.argtypes = []
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL,
                                  wintypes.LPCWSTR]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


def read_work_mark():
    """Read and validate the shared work mark.

    Returns (fresh, source, updated_epoch, display, release): fresh is True only when the
    mark parses, has a numeric non-bool updated_epoch, and that epoch is
    within the standing freshness window; source and updated_epoch are
    the mark's fields when it parsed (else None). The mark is
    deliberately shared with all Muse work rather than identifying a
    particular runner: its existing meaning is that Muse is working on
    this PC. Validate both its shape and timestamp before trusting it,
    so missing, unreadable, corrupt, or unexpectedly typed data can
    never suppress the standing monitors-off behavior. The 30-second
    future tolerance handles minor clock skew without allowing an
    implausibly future-dated mark to hold the displays indefinitely.
    """
    try:
        with open(WORK_MARK_PATH, "r", encoding="utf-8") as f:
            mark = json.load(f)
        if not isinstance(mark, dict):
            return (False, None, None, False, False)
        updated_epoch = mark.get("updated_epoch")
        if isinstance(updated_epoch, bool) or not isinstance(
            updated_epoch, (int, float)
        ):
            return (False, None, None, False, False)
        source = mark.get("source")
        if not isinstance(source, str):
            # A mark without a usable source string cannot be told apart
            # from the watcher's, and v2.3 may only hold for stamps it
            # can attribute - treat it as unattributed (never explicit).
            source = None
        age = time.time() - updated_epoch
        fresh = age >= -30 and age <= WORK_MARK_FRESH_SECONDS
        # Strict identity, not truthiness: only JSON true opts in.
        # "true"/1/missing must never hold screens on (FIX-232).
        display = mark.get("display") is True
        release = mark.get("display_release") is True
        return (fresh, source, updated_epoch, display, release)
    except Exception:
        # Any failure must fail closed: a bad mark must never keep the
        # displays on in place of the normal idle-based monitor-off behavior.
        return (False, None, None, False, False)


def load_explicit_state():
    """Load the remembered explicit-stamp epoch from the state file.

    Returns (epoch, source) or (None, None). The state file is
    monitor_off's private memory (see the v2.3 header note for why the
    memory cannot live in the shared mark). It must fail closed exactly
    like the mark does: a missing, corrupt, or mistyped state file
    means "no explicit stamp remembered", which yields normal
    monitors-off behavior - a broken state file must never manufacture
    a hold. A future-dated epoch beyond the same 30 s skew tolerance
    the mark gets is rejected for the same reason: an implausible
    timestamp must not hold the displays on.
    """
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            state = json.load(f)
        if not isinstance(state, dict):
            return (None, None)
        epoch = state.get("last_display_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, (int, float)):
            return (None, None)
        if time.time() - epoch < -30:
            return (None, None)
        source = state.get("last_display_source")
        if not isinstance(source, str):
            source = None
        return (epoch, source)
    except Exception:
        # Fail closed, exactly like the mark: a state file that cannot
        # be read or parsed means "no stamp remembered", never a hold.
        return (None, None)


def save_explicit_state(epoch, source):
    """Persist the remembered explicit-stamp epoch, best-effort.

    Written via a temp file + os.replace so a crash mid-write can never
    leave a truncated state file behind for the next start to misread
    (it would fail closed anyway, but a clean replace keeps the memory
    intact across the restart that matters - e.g. a deploy bounce
    mid-grind). Failures are swallowed: persistence exists so a restart
    does not drop a live hold, but a failed write must never kill the
    loop - the in-memory value still covers this process's lifetime.
    """
    try:
        tmp_path = STATE_PATH + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(
                {"last_display_epoch": epoch, "last_display_source": source},
                f,
            )
        os.replace(tmp_path, STATE_PATH)
    except OSError:
        pass


def idle_seconds():
    """Seconds since the last keyboard/mouse input in THIS session.

    GetLastInputInfo is only meaningful inside the interactive session
    (an idle reading taken from any other session is false - the
    Nov 30, 2026 lesson), which is why this script runs at logon in
    Samuel's session. Both tick values are 32-bit and wrap every
    ~49.7 days, so the subtraction is masked to 32 bits: without the
    mask a wrap would produce a huge or negative idle and could turn
    the monitors off (or keep them on) for the wrong reason. On API
    failure return 0.0 - "input just happened" - because the safe
    direction for a failed reading is to leave the displays alone,
    never to blank them on no evidence.
    """
    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    if not user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    elapsed_ms = (kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF
    return elapsed_ms / 1000.0


def monitors_off():
    return _monitor_power(MONITOR_OFF)


def monitors_on():
    # Wake for a display-opt-in task. Broadcast only, never synthetic
    # input: a fake mouse move would reset GetLastInputInfo and make
    # Samuel look active to the idle/hibernation sensors.
    return _monitor_power(MONITOR_ON)


def _monitor_power(state):
    """Broadcast a monitor-power command with a timeout.

    Returns True when the broadcast completed within the timeout.
    SMTO_ABORTIFHUNG plus the 2 s cap are load-bearing: a plain
    SendMessage to HWND_BROADCAST waits on every top-level window in
    the session, so one hung app could freeze this loop forever and
    the monitors would never turn off again. The timeout makes a hung
    receiver cost one logged failure and a 30 s re-send instead.
    """
    # DWORD_PTR, not DWORD (0147): lpdwResult is pointer-sized.
    result = DWORD_PTR()
    ok = user32.SendMessageTimeoutW(
        HWND_BROADCAST,
        WM_SYSCOMMAND,
        SC_MONITORPOWER,
        state,
        SMTO_ABORTIFHUNG,
        SEND_TIMEOUT_MS,
        ctypes.byref(result),
    )
    return bool(ok)


def log(msg):
    # Logging must never kill the daemon: if the log file is briefly
    # unavailable (rotation, a locked handle), the monitor-off loop is
    # worth more than the log line, so OSError is swallowed here - the
    # same pattern every watcher in this folder uses.
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def acquire_mutex():
    """Create the singleton mutex, retrying briefly on contention.

    A restart can race the previous instance's shutdown: the old process
    still holds the named mutex for a moment, so CreateMutexW returns a
    valid handle plus ERROR_ALREADY_EXISTS. That handle is not ownership -
    close it before retrying (keeping it open would keep the named mutex
    object alive and the retry could never succeed; never ReleaseMutex a
    mutex this process does not own). Retry once a second up to a 30 s
    ceiling on a monotonic deadline, and retry ONLY on
    ERROR_ALREADY_EXISTS: a NULL handle with any other error is logged
    with its real code and fails immediately. Every outcome is logged -
    no silent exit path.

    Returns the acquired handle (the caller keeps it referenced for the
    process's life), or None if acquisition failed.
    """
    start = time.monotonic()
    deadline = start + MUTEX_RETRY_BUDGET_SECONDS
    attempt = 0
    contended = False
    last_progress = start
    while True:
        attempt += 1
        handle = kernel32.CreateMutexW(None, False, "MuseMonitorOff")
        err = ctypes.get_last_error()
        if handle and err != ERROR_ALREADY_EXISTS:
            if contended:
                log("monitor_off: mutex acquired after contention "
                    "(attempt %d, %.1fs elapsed)"
                    % (attempt, time.monotonic() - start))
            return handle
        if not handle:
            log("monitor_off: mutex create failed (error %d)" % err)
            return None
        # Contention: another instance holds the mutex for now.
        kernel32.CloseHandle(handle)
        now = time.monotonic()
        if not contended:
            contended = True
            log("monitor_off: mutex contention - another instance holds "
                "MuseMonitorOff (attempt %d); retrying up to %ds"
                % (attempt, MUTEX_RETRY_BUDGET_SECONDS))
        if now >= deadline:
            log("monitor_off: mutex still contended after %d attempts "
                "(%.1fs elapsed) - exiting" % (attempt, now - start))
            return None
        if now - last_progress >= 10:
            last_progress = now
            log("monitor_off: still waiting for mutex (attempt %d, "
                "%.1fs elapsed)" % (attempt, now - start))
        time.sleep(min(MUTEX_RETRY_INTERVAL_SECONDS, deadline - now))


def main():
    """Entrypoint: own the singleton mutex, then poll forever.

    Returns 1 without starting anything when the mutex cannot be
    acquired - a second live instance already owns the displays, and
    two loops broadcasting against each other would fight. Once the
    loop starts it never exits on its own: every per-poll failure is
    caught, logged, and retried next poll, because a dead monitor_off
    leaves the screens on with nothing to turn them off.
    """
    mutex = acquire_mutex()
    if not mutex:
        return 1
    log("monitor_off started %s (pid %d, idle limit %ds, resend %ds)"
        % (VERSION, os.getpid(), IDLE_LIMIT_SECONDS, RESEND_EVERY_SECONDS))
    # Both timers start only now, after acquisition, so a contention
    # retry can never shift the first re-send or manufacture a gap.
    last_send = None       # monotonic time of the last off broadcast; None = none yet
    off_active = False     # monitors believed off (for input-transition logging)
    prev_wall = None       # wall time of the previous poll; None until the first poll
    grace_polls = 0        # polls to skip sending after a detected resume gap
    # v2.3 explicit-stamp memory, seeded from the persisted state file so
    # a restart (deploy bounce, crash, logon) does not drop a hold that
    # was live when the previous instance stopped. Seeded value is only
    # ever a starting point: the first poll's mark observation refreshes
    # it, and the 720 s age check below ages it out on the same terms as
    # any in-run observation.
    last_explicit_epoch, last_explicit_source = load_explicit_state()
    # Three-way mark state for transition-only logging, so the log shows
    # WHY the displays are (not) held without a line every 5 seconds:
    # "held" (stand-down active), "watcher" (mark fresh but watcher-only
    # or explicit stamp too old - narrowed out by v2.3), "none" (mark
    # stale or absent). None until the first poll, like prev_wall.
    mark_state = None
    on_sent_for_hold = False  # one monitors-on per hold (retried only on failure)
    while True:
        try:
            now_wall = time.time()
            if prev_wall is None:
                # First poll: establish the baseline and skip the gap
                # check entirely - no arithmetic is ever done against
                # None, so no comparison against it can creep back in.
                prev_wall = now_wall
            else:
                gap = now_wall - prev_wall - CHECK_EVERY_SECONDS
                prev_wall = now_wall
                if gap > GAP_THRESHOLD_SECONDS:
                    # Suspended (hibernate/sleep): the physical displays
                    # may be back on whatever we believe. Accelerate:
                    # make a re-send due after one grace poll.
                    # FIX-247 Bug B: the reverse desync is just as real -
                    # a display hold live across the suspend had already
                    # sent monitors-on before it, so on_sent_for_hold
                    # stayed True and the on broadcast was never re-sent
                    # after resume, leaving black screens under a live
                    # hold. Physical state is unknown after a gap, so
                    # BOTH broadcast memories reset; the held/idle logic
                    # below re-sends whichever one current state calls
                    # for (on immediately, off after the grace poll).
                    log("resume gap detected (+%.0fs) - off timer reset" % gap)
                    last_send = None
                    grace_polls = 1
                    on_sent_for_hold = False
                    off_active = False
                elif gap < GAP_NEGATIVE_THRESHOLD_SECONDS:
                    # The wall clock stepped backward (e.g. a time sync):
                    # not a resume, but the same caution applies - and
                    # the same FIX-247 reset, since a clock step can also
                    # be how a suspend presents to wall time.
                    log("clock stepped backward (%.0fs) - off timer reset" % gap)
                    last_send = None
                    grace_polls = 1
                    on_sent_for_hold = False
                    off_active = False
            idle = idle_seconds()
            mark_fresh, mark_source, mark_epoch, mark_display, mark_release = read_work_mark()
            if (
                mark_fresh
                and mark_source is not None
                and mark_source != WATCHER_SOURCE
                and mark_display
            ):
                # A fresh mark from any explicit writer (an agent's
                # mark-muse-work stamp, the runner's stamp, any
                # caller-supplied source) is a task saying "I need the
                # displays". Remember its epoch in monitor_off's OWN
                # memory because the mark itself will not keep this
                # attribution: the watcher relabels the on-disk mark
                # with its own source within about a minute of any
                # stamp, so the source visible later is not evidence
                # about who stamped. Only fresh marks update the
                # memory (a stale explicit mark's epoch is old anyway,
                # and gating on freshness keeps a leftover file from
                # being re-learned as new evidence), and the memory
                # only ever moves forward - an out-of-order observation
                # must not rewind it and cut a live hold short.
                if last_explicit_epoch is None or mark_epoch > last_explicit_epoch:
                    last_explicit_epoch = mark_epoch
                    last_explicit_source = mark_source
                    save_explicit_state(last_explicit_epoch, last_explicit_source)
            # The v2.3 hold decision needs BOTH halves: the shared mark
            # fresh (v2.2 semantics - this is also what keeps the
            # hibernation consumers' meaning untouched, since they read
            # the same file) AND an explicit stamp inside the same
            # 720 s window. Either half alone is not enough: a fresh
            # watcher-only mark is background activity, not a task
            # asking for the displays; an explicit stamp with a stale
            # overall mark means the work itself has stopped being
            # observed, so the hold must not outlive it.
            if (mark_fresh and mark_release and mark_source is not None
                    and mark_source != WATCHER_SOURCE
                    and last_explicit_epoch is not None
                    and mark_epoch > last_explicit_epoch):
                # Task said display no longer needed: drop the memory
                # (persisted as nulls, which load fail-closed) so the
                # normal idle path turns screens off again this poll.
                last_explicit_epoch = None
                last_explicit_source = None
                save_explicit_state(None, None)
                log("display released by task - monitors free to turn off")
            explicit_recent = (
                last_explicit_epoch is not None
                and -30 <= now_wall - last_explicit_epoch <= EXPLICIT_MARK_FRESH_SECONDS
            )
            held = mark_fresh and explicit_recent
            if held:
                new_state = "held"
            elif mark_fresh:
                new_state = "watcher"
            else:
                new_state = "none"
            if new_state != mark_state:
                if new_state == "held":
                    log("display opt-in work mark - holding monitors on "
                        "(last explicit stamp source: %s)"
                        % (last_explicit_source or "unknown"))
                elif new_state == "watcher":
                    log("work mark fresh but no display opt-in within "
                        "%ds; normal monitors-off behavior"
                        % EXPLICIT_MARK_FRESH_SECONDS)
                else:
                    log("work mark stale or absent - normal monitors-off behavior resumed")
                mark_state = new_state
            if not held:
                on_sent_for_hold = False
            if held:
                if not on_sent_for_hold:
                    ok = monitors_on()
                    log("monitors on for display task%s" % ("" if ok else " FAILED (broadcast timeout/error)"))
                    on_sent_for_hold = ok
                    if ok:
                        off_active = False
                # An explicit task is actively working on this PC and
                # needs the displays available to visible-page
                # automation; clearing last_send ensures that if the
                # hold ends, the normal idle path can send immediately
                # rather than waiting out a previous broadcast's
                # 30-second interval.
                last_send = None
                if idle < IDLE_LIMIT_SECONDS:
                    if off_active:
                        log("input detected (idle %.0fs) - monitors free to wake" % idle)
                    off_active = False
                    grace_polls = 0
            elif idle >= IDLE_LIMIT_SECONDS:
                if grace_polls > 0:
                    grace_polls -= 1
                elif last_send is None or (
                    time.monotonic() - last_send >= RESEND_EVERY_SECONDS
                ):
                    # Recheck idle immediately before sending.
                    idle = idle_seconds()
                    if idle >= IDLE_LIMIT_SECONDS:
                        ok = monitors_off()
                        if ok:
                            log("monitors off%s (idle %.0fs)"
                                % (" - resend" if off_active else "", idle))
                        else:
                            log("monitors off FAILED (broadcast timeout/error)"
                                " (idle %.0fs)" % idle)
                        last_send = time.monotonic()
                        off_active = True
            else:
                if off_active:
                    log("input detected (idle %.0fs) - monitors free to wake" % idle)
                off_active = False
                last_send = None
                grace_polls = 0
        except Exception as exc:  # never die on a bad reading
            log("error: %r" % (exc,))
        time.sleep(CHECK_EVERY_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
