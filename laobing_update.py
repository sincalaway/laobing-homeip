"""云上老兵 · 家宽版 面板一键更新：查 main 最新 commit，下载代码包替换，失败回滚。

数据/凭据/证书都在 DATA_DIR（与 app 目录分离），更新只换 app 代码目录，
不碰 data。worker 拷贝到 DATA_DIR 后 setsid 独立运行，面板重启不中断更新。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

REPO = os.environ.get("LAOBING_GITHUB_REPO", "sincalaway/laobing-homeip")
API_COMMIT = f"https://api.github.com/repos/{REPO}/commits/main"
REQUIRED = ("vpngate_manager.py", "laobing_features.py", "laobing_tls_proxy.py",
            "laobing_singbox.py", "install.sh", "VERSION")
SERVICES = ("laobing-panel", "laobing-singbox", "laobing-tls")


def _get(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": "laobing-homeip-updater",
        "Accept": "application/vnd.github+json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def current_build(data_dir: Path) -> dict[str, Any]:
    try:
        data = json.loads((data_dir / "laobing_build.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def check_main(data_dir: Path, version: str) -> dict[str, Any]:
    payload = json.loads(_get(API_COMMIT).decode("utf-8"))
    sha = str(payload.get("sha") or "")
    if len(sha) != 40:
        raise ValueError("GitHub main commit 返回格式无效")
    commit = payload.get("commit") or {}
    message = str(commit.get("message") or "").strip().splitlines()
    cur = str(current_build(data_dir).get("commit") or "")
    return {
        "ok": True,
        "channel": "main",
        "current_version": version,
        "current_commit": cur,
        "current_commit_short": cur[:7] if cur else "",
        "latest_commit": sha,
        "latest_commit_short": sha[:7],
        "latest_message": message[0] if message else "",
        "latest_date": str((commit.get("committer") or {}).get("date") or ""),
        "commit_url": f"https://github.com/{REPO}/commit/{sha}",
        "repo_url": f"https://github.com/{REPO}",
        # 老安装没记录 commit 时视为可更新，更新后写入记录即可准确判断
        "update_available": cur != sha,
    }


STEP_PERCENT = {"starting": 2, "downloading": 15, "verifying": 35,
                "installing": 50, "seed": 62, "restarting": 75,
                "waiting": 85, "probing": 95, "rolling_back": 85,
                "done": 100, "error": 0}


def _status(data_dir: Path, state: str, detail: str = "",
            percent: int | None = None) -> None:
    if percent is None:
        percent = STEP_PERCENT.get(state, 0)
    try:
        (data_dir / "update_status.json").write_text(
            json.dumps({"state": state, "detail": detail,
                        "percent": percent, "at": int(time.time())},
                       ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def merge_seed(app_dir: Path, data_dir: Path) -> int:
    """种子快照随更新分发：新版 seed 合并进 data 种子池（保留本机
    已积累端点与探测状态），返回合并后总端点数，失败返回 0 不挡更新。"""
    src_seed = app_dir / "seed" / "seed_pool.json"
    dest = data_dir / "seed_pool.json.gz"
    if not src_seed.is_file():
        return 0
    try:
        sys.path.insert(0, str(app_dir))
        import laobing_seed as seed
        incoming = seed.load_pool(src_seed)
        local = seed.load_pool(dest) if dest.is_file() else []
        merged = seed.merge_pool(local, incoming)
        tmp = dest.with_suffix(".gz.tmp")
        seed.save_pool(merged, tmp)
        os.replace(tmp, dest)
        # 写标记，面板启动自愈合并据此跳过重复合并
        (data_dir / "bundled_seed.json").write_text(json.dumps(
            {"sha256": hashlib.sha256(src_seed.read_bytes()).hexdigest(),
             "size": src_seed.stat().st_size, "total": len(merged),
             "merged_at": int(time.time())}), encoding="utf-8")
        return len(merged)
    except Exception as exc:  # 不静默：进 update.log，面板启动还会自愈补合并
        print(f"merge_seed failed: {exc!r}", file=sys.stderr, flush=True)
        return 0


def _probe_latency(ui_port: int) -> int:
    start = time.time()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{ui_port}/")
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read(64)
    except urllib.error.HTTPError:
        pass
    except OSError:
        return 0
    return max(1, int((time.time() - start) * 1000))


def _restart() -> None:
    subprocess.run(["systemctl", "restart", *SERVICES],
                   capture_output=True, timeout=120)


def _healthy(ui_port: int) -> bool:
    for _ in range(30):
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{ui_port}/")
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status < 500:
                    return True
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                return True
        except OSError:
            pass
        time.sleep(2)
    return False


def apply_update(app_dir: Path, data_dir: Path, sha: str, ui_port: int = 8787) -> None:
    """worker 进程内执行：下载→校验→备份→替换→重启→健康检查→失败回滚。"""
    home = app_dir.parent
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = home / f"app.bak-{stamp}"
    staging = Path(tempfile.mkdtemp(prefix="laobing-update-", dir=str(home)))
    try:
        _status(data_dir, "downloading", sha[:7])
        tarball = staging / "main.tar.gz"
        tarball.write_bytes(_get(f"https://github.com/{REPO}/archive/{sha}.tar.gz", 120))
        extract = staging / "src"
        extract.mkdir()
        with tarfile.open(tarball, "r:gz") as tar:
            members = tar.getmembers()
            for m in members:  # 防路径穿越
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise ValueError(f"代码包含非法路径 {m.name}")
            tar.extractall(extract, filter="data")
        roots = [p for p in extract.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise ValueError("代码包结构异常")
        src = roots[0]
        for name in REQUIRED:
            if not (src / name).is_file():
                raise ValueError(f"代码包缺 {name}")
        _status(data_dir, "verifying", sha[:7])
        for name in REQUIRED:
            if name.endswith(".py"):
                subprocess.run([sys.executable, "-m", "py_compile", str(src / name)],
                               check=True, capture_output=True, timeout=60)
        shutil.rmtree(src / "__pycache__", ignore_errors=True)
        # app 内若有 vpngate_data（开发布局）保留，不随代码替换丢失
        if (app_dir / "vpngate_data").is_dir() and not (src / "vpngate_data").exists():
            shutil.copytree(app_dir / "vpngate_data", src / "vpngate_data")
        _status(data_dir, "installing", sha[:7])
        os.replace(app_dir, backup)
        try:
            os.replace(src, app_dir)
        except OSError:
            os.replace(backup, app_dir)
            raise
        (data_dir / "laobing_build.json").write_text(json.dumps(
            {"commit": sha, "channel": "main", "updated_at": int(time.time())}),
            encoding="utf-8")
        _status(data_dir, "seed", sha[:7])
        seed_total = merge_seed(app_dir, data_dir)
        _status(data_dir, "restarting",
                f"种子池 {seed_total} 端点" if seed_total else sha[:7])
        _restart()
        _status(data_dir, "waiting", sha[:7])
        if not _healthy(ui_port):
            _status(data_dir, "rolling_back", sha[:7])
            failed = home / f"app.failed-{stamp}"
            os.replace(app_dir, failed)
            os.replace(backup, app_dir)
            _restart()
            raise RuntimeError("新版面板健康检查未通过，已回滚旧版")
        _status(data_dir, "probing", sha[:7])
        latency = _probe_latency(ui_port)
        _status(data_dir, "done",
                f"{sha[:7]} · 面板响应 {latency}ms" if latency else sha[:7])
    except Exception as exc:
        _status(data_dir, "error", str(exc))
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def start_update(app_dir: Path, data_dir: Path, sha: str, ui_port: int = 8787) -> None:
    """把 worker 拷贝到 data 目录独立运行，面板重启不中断。"""
    worker = data_dir / "laobing_update_worker.py"
    shutil.copyfile(Path(__file__).resolve(), worker)
    _status(data_dir, "starting", sha[:7])
    log = open(data_dir / "update.log", "ab")
    subprocess.Popen(
        [sys.executable, str(worker), str(app_dir), str(data_dir), sha, str(ui_port)],
        stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)


if __name__ == "__main__":
    apply_update(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3],
                 int(sys.argv[4]) if len(sys.argv) > 4 else 8787)
