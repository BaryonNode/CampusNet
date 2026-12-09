"""计划任务注册：自动认证（进程零常驻）。

两个触发源，互为补充：

1. **网络链路建立** —— `Microsoft-Windows-NetworkProfile/Operational` 的 Event ID 10000
   （插网线、无线关联成功时由系统写入）。适合"Windows 自己连上了"的场景。
2. **用户登录** —— 开机登录后延迟一小段时间主动跑一次。
   适合"Windows 没自动连上校园网"的场景：这一次运行会主动执行 `netsh wlan connect`。

任务用 `MultipleInstancesPolicy=IgnoreNew`，两个触发器撞在一起时不会重复干活。

做法：生成任务 XML 交给 `schtasks /Create /XML`（XML 必须是 UTF-16LE）。
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tempfile

from . import APP_NAME, app_root, decode_console, is_frozen, log

TASK_NAME = "CampusNet Auto Connect"
_EVENT_LOG = "Microsoft-Windows-NetworkProfile/Operational"

# 两个触发器的默认延迟（秒）
DEFAULT_EVENT_DELAY = 5      # 事件触发后等 5 秒，让 DHCP / 路由表稳定
DEFAULT_LOGON_DELAY = 3      # 登录后等 3 秒；无线服务与网卡由脚本自己等，不靠这个延迟

# 巡检模式：每隔多少分钟检查一次是否断网（watch=True 时启用）
DEFAULT_WATCH_MINUTES = 5
WATCH_MIN_MINUTES = 1
WATCH_MAX_MINUTES = 120

# 三个触发器各自独立，按需要拼装。
# 网络建立（Event ID 10000）
_EVENT_TRIGGER = """    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="{eventlog}"&gt;&lt;Select Path="{eventlog}"&gt;*[System[(EventID=10000)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
      <Delay>{event_delay}</Delay>
    </EventTrigger>
"""

# 用户登录
_LOGON_TRIGGER = """    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>{logon_delay}</Delay>
    </LogonTrigger>
"""

# 巡检：Repetition 让它从注册起每 N 分钟跑一次；
# StartBoundary 放在过去，注册后立即开始计时。
_WATCH_TRIGGER = """    <TimeTrigger>
      <Repetition>
        <Interval>PT{minutes}M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
"""

_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
  </RegistrationInfo>
  <Triggers>
{triggers}  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <StartWhenAvailable>true</StartWhenAvailable>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _launch_command(watch: bool = False) -> tuple[str, str]:
    """返回 (可执行文件, 参数)。打包成 exe 与源码运行两种情形。

    watch=True 时追加 `--monitor`，让脚本在校园网不在范围内时直接跳过。
    """
    extra = " --monitor" if watch else ""
    root = app_root()
    if is_frozen():
        # 打包后：优先用窗口版（无控制台），避免任务运行时闪一下黑框
        exe = pathlib.Path(sys.executable)
        gui = exe.with_name("CampusNet.exe")
        if gui.exists():
            return str(gui), "--silent" + extra
        return str(exe), "--silent" + extra

    exe = sys.executable
    # 优先用 pythonw，避免弹黑框
    cand = pathlib.Path(exe).with_name("pythonw.exe")
    if cand.exists():
        exe = str(cand)
    entry = root / "connect.py"
    return exe, '"%s" --silent%s' % (entry, extra)


def _run(args: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, (decode_console(p.stdout) + decode_console(p.stderr)).strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return 1, str(exc)


def current_user() -> str:
    """当前用户的 `域\\用户名` 形式（本地账户时域就是机器名）。"""
    domain = os.environ.get("USERDOMAIN", "")
    name = os.environ.get("USERNAME", "")
    return ("%s\\%s" % (domain, name)) if domain and name else (name or "")


def install(boot: bool = True,
            watch: bool = False,
            watch_minutes: int = DEFAULT_WATCH_MINUTES,
            event_delay: int = DEFAULT_EVENT_DELAY,
            logon_delay: int = DEFAULT_LOGON_DELAY) -> tuple[bool, str]:
    """注册计划任务。三种触发器可以自由组合。

    boot=True  —— 网络建立（Event ID 10000）+ 用户登录，两个触发器
    watch=True —— 再加「每 N 分钟」巡检触发器，断网会自动重连
    两个都为 False 时不注册（等同于移除）。
    """
    logger = log.get()
    if not boot and not watch:
        return False, "开机自动认证和自动巡检都没启用，无需注册任务。"

    root = str(app_root())
    command, arguments = _launch_command(watch=watch)
    user = current_user()
    minutes = clamp_minutes(watch_minutes)

    parts = []
    if boot:
        parts.append(_EVENT_TRIGGER.format(
            eventlog=_EVENT_LOG, event_delay="PT%dS" % max(0, event_delay)))
        parts.append(_LOGON_TRIGGER.format(
            user=user.replace("&", "&amp;").replace("<", "&lt;"),
            logon_delay="PT%dS" % max(0, logon_delay)))
    if watch:
        parts.append(_WATCH_TRIGGER.format(minutes=minutes))

    what = []
    if boot:
        what.append("登录后 %d 秒与网络建立后 %d 秒自动认证"
                    % (max(0, logon_delay), max(0, event_delay)))
    if watch:
        what.append("每 %d 分钟巡检一次，断网且校园网在范围内就自动重连" % minutes)

    xml = _TASK_XML.format(
        description="%s：%s" % (APP_NAME, "；".join(what)),
        triggers="".join(parts),
        command=command.replace("&", "&amp;"),
        arguments=arguments.replace("&", "&amp;").replace("<", "&lt;"),
        workdir=root.replace("&", "&amp;"),
    )

    fd, path = tempfile.mkstemp(suffix=".xml", prefix="campusnet_task_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(xml.encode("utf-16"))          # schtasks 要求 UTF-16
        code, out = _run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", path, "/F"])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    if code == 0:
        logger.info("已注册计划任务：%s（开机=%s 巡检=%s）",
                    TASK_NAME, "开" if boot else "关",
                    ("每 %d 分钟" % minutes) if watch else "关")
        return True, "已注册：\n· " + "\n· ".join(what)
    logger.error("注册计划任务失败：%s", out[:200])
    return False, "注册失败：%s" % out[:200]


def clamp_minutes(value) -> int:
    """把用户输入的巡检间隔夹到 1~120 分钟。"""
    try:
        m = int(str(value).strip())
    except (TypeError, ValueError):
        m = DEFAULT_WATCH_MINUTES
    return max(WATCH_MIN_MINUTES, min(WATCH_MAX_MINUTES, m))


def current_config() -> dict:
    """读回当前注册任务的配置，供界面显示。

    返回 {'installed': bool, 'boot': bool, 'watch': bool, 'minutes': int}
    """
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if code != 0:
        return {"installed": False, "boot": False, "watch": False, "minutes": 0}
    watch = "<TimeTrigger>" in out and "<Repetition>" in out
    minutes = 0
    if watch:
        m = re.search(r"<Interval>PT(\d+)M</Interval>", out)
        minutes = int(m.group(1)) if m else DEFAULT_WATCH_MINUTES
    return {
        "installed": True,
        "boot": ("<EventTrigger>" in out) or ("<LogonTrigger>" in out),
        "watch": watch,
        "minutes": minutes,
    }


def uninstall() -> tuple[bool, str]:
    code, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    if code == 0:
        return True, "已移除计划任务。"
    return False, "移除失败：%s" % out[:200]


def status() -> tuple[bool, str]:
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME])
    if code == 0:
        return True, out
    return False, "未注册"


def watch_enabled() -> bool | None:
    """当前注册的任务是否带"每 N 分钟巡检"触发器。None = 未注册/查不到。"""
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if code != 0:
        return None
    return "<TimeTrigger>" in out and "<Repetition>" in out


def run_now() -> tuple[bool, str]:
    code, out = _run(["schtasks", "/Run", "/TN", TASK_NAME], timeout=60)
    if code == 0:
        return True, "已触发一次（当前若已联网，会立即退出）"
    return False, "触发失败：%s" % out[:200]


if __name__ == "__main__":
    log.setup("INFO")
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    if action == "install":
        print(install())
    elif action == "uninstall":
        print(uninstall())
    elif action == "run":
        print(run_now())
    else:
        ok, msg = status()
        print("已注册" if ok else msg)
        if ok:
            print(msg[:600])
