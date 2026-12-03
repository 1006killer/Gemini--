#!/usr/bin/env python3
"""Sync Antigravity conversations, artifacts, skills, and compressed media to Git archive."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parent.parent
BRAIN_DIR = Path(r"C:\Users\20443\.gemini\antigravity\brain")
USER_SKILLS_DIR = Path(r"C:\Users\20443\.gemini\config\skills")
PLUGIN_SKILLS_DIR = Path(r"C:\Users\20443\.gemini\config\plugins")

EXCLUDE_CIDS = {"tempmediaStorage"}
SKIP_ARTIFACT_DIRS = {".system_generated", ".user_uploaded", "browser_sandbox", "scratch"}
SKIP_SCAN_DIRS = {".cache", "node_modules", ".venv", "venv", "__pycache__", ".git"}
SKIP_EXTENSIONS = {".onnx", ".pak", ".db", ".sqlite", ".sqlite3", ".safetensors", ".bin", ".pt", ".pth", ".pyc", ".jsonl"}

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff"}
VIDEO_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".m4v"}
MEDIA_EXTS = IMAGE_EXTS | VIDEO_EXTS | {".gif"}

TEXT_REDACT_EXTS = {".md", ".txt", ".html", ".htm", ".json", ".csv", ".yaml", ".yml", ".xml"}

MAX_FILE_BYTES = 95 * 1024 * 1024
MAX_REPO_BYTES = 900 * 1024 * 1024
TZ_CN = timezone(timedelta(hours=8))

STATE_FILE = REPO_ROOT / "tools" / ".sync_state.json"

REDACT_PATTERNS = [
    (re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED_USER]:[REDACTED_PASS]@"),
    (re.compile(r"\b(ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9_]{20,}|ghs_[A-Za-z0-9_]{20,})\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\b(sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"((?:账号|用户名|账户|username|account)\s*[：:=]\s*)(\S+)", re.IGNORECASE), r"\1[REDACTED_ACCOUNT]"),
    (re.compile(r"((?:密码|口令|password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[：:=]\s*)(\S+)", re.IGNORECASE), r"\1[REDACTED_SECRET]"),
    (re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)"), "[REDACTED_PHONE]"),
]


def redact_text(text: str) -> str:
    """Redact credentials, tokens, emails, and phone numbers from text."""
    for pattern, repl in REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def is_within(path: Path, parent: Path) -> bool:
    """Return True if path is inside parent (resolved)."""
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def clean_user_content(raw: str) -> str:
    """Strip Antigravity wrapper tags from USER_INPUT content."""
    m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", raw, re.DOTALL)
    text = m.group(1) if m else raw
    text = re.sub(r"<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>", "", text, flags=re.DOTALL)
    return redact_text(text.strip())


def parse_iso_cn(ts: str) -> str:
    """Convert ISO timestamp to YYYY-MM-DD HH:MM:SS (+08:00)."""
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(TZ_CN)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts[:19].replace("T", " ")


def file_sig(path: Path) -> str:
    """Fast file signature based on mtime_ns and size."""
    st = path.stat()
    return f"{st.st_mtime_ns}:{st.st_size}"


def load_state() -> dict[str, Any]:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"conversations": {}, "outputs": {}, "media": {}}


def save_state(state: dict[str, Any]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def sync_conversations(state: dict[str, Any]) -> tuple[int, int, list[dict[str, Any]]]:
    """Export and redact conversations to conversations/*.md."""
    conv_dir = REPO_ROOT / "conversations"
    conv_dir.mkdir(parents=True, exist_ok=True)

    added = 0
    updated = 0
    records: list[dict[str, Any]] = []

    if not BRAIN_DIR.exists():
        return 0, 0, []

    for entry in sorted(BRAIN_DIR.iterdir()):
        if not entry.is_dir() or entry.name in EXCLUDE_CIDS:
            continue
        if is_within(entry, REPO_ROOT):
            continue
        cid = entry.name
        transcript = entry / ".system_generated" / "logs" / "transcript.jsonl"
        if not transcript.exists():
            continue

        sig = file_sig(transcript)
        short_id = cid[:8]
        prev = state["conversations"].get(cid)

        messages: list[dict[str, str]] = []
        models: set[str] = set()
        first_ts = ""
        last_ts = ""

        with transcript.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                t = obj.get("type")
                ts = obj.get("created_at", "")
                if ts:
                    if not first_ts:
                        first_ts = ts
                    last_ts = ts

                if t == "USER_INPUT":
                    content = obj.get("content", "")
                    if isinstance(content, str):
                        cleaned = clean_user_content(content)
                        if cleaned:
                            messages.append({"role": "User", "time": parse_iso_cn(ts), "text": cleaned})
                elif t == "PLANNER_RESPONSE":
                    model = obj.get("model", "")
                    if model:
                        models.add(model)
                    content = obj.get("content", "")
                    if isinstance(content, str) and content.strip():
                        messages.append({"role": "Assistant", "time": parse_iso_cn(ts), "text": redact_text(content.strip())})

        if not messages:
            continue

        date_str = parse_iso_cn(first_ts)[:10] or datetime.now(TZ_CN).strftime("%Y-%m-%d")
        first_user = next((m["text"] for m in messages if m["role"] == "User"), cid)
        title = re.sub(r"\s+", " ", first_user).strip()[:60]
        filename = f"{date_str}_{short_id}.md"
        out_path = conv_dir / filename

        records.append({
            "cid": cid,
            "short_id": short_id,
            "filename": filename,
            "date": date_str,
            "start": parse_iso_cn(first_ts),
            "end": parse_iso_cn(last_ts),
            "title": title,
            "turns": len(messages),
            "models": ", ".join(sorted(models)) if models else "-",
        })

        if prev and prev.get("sig") == sig and out_path.exists():
            continue

        is_new = prev is None and not out_path.exists()
        lines = [
            f"# {title}",
            "",
            f"- **Conversation ID**: `{cid}`",
            f"- **开始时间**: {parse_iso_cn(first_ts)}",
            f"- **最后更新**: {parse_iso_cn(last_ts)}",
            f"- **模型**: {', '.join(sorted(models)) if models else '-'}",
            f"- **消息数**: {len(messages)}",
            "",
            "---",
            "",
        ]
        for msg in messages:
            lines.append(f"### {msg['role']} ({msg['time']})")
            lines.append("")
            lines.append(msg["text"])
            lines.append("")

        out_path.write_text("\n".join(lines), encoding="utf-8")
        state["conversations"][cid] = {"sig": sig, "filename": filename}
        if is_new:
            added += 1
        else:
            updated += 1

    return added, updated, records


def sync_outputs(state: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Collect non-media artifacts from brain/<cid>/ into outputs/."""
    outputs_dir = REPO_ROOT / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    added = 0
    records: list[dict[str, Any]] = []

    if not BRAIN_DIR.exists():
        return 0, []

    for entry in sorted(BRAIN_DIR.iterdir()):
        if not entry.is_dir() or entry.name in EXCLUDE_CIDS:
            continue
        if is_within(entry, REPO_ROOT):
            continue
        cid = entry.name
        short_id = cid[:8]

        for item in sorted(entry.iterdir()):
            if item.name.startswith(".") or item.name in SKIP_ARTIFACT_DIRS or item.name in SKIP_SCAN_DIRS:
                continue
            if item.is_file():
                ext = item.suffix.lower()
                if ext in MEDIA_EXTS or ext in SKIP_EXTENSIONS:
                    continue
                if item.stat().st_size > MAX_FILE_BYTES:
                    continue
                rel_key = f"{short_id}/{item.name}"
                dest = outputs_dir / short_id / item.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                sig = file_sig(item)
                prev_sig = state["outputs"].get(rel_key)
                if prev_sig != sig or not dest.exists():
                    if ext in TEXT_REDACT_EXTS:
                        txt = item.read_text(encoding="utf-8", errors="replace")
                        dest.write_text(redact_text(txt), encoding="utf-8")
                    else:
                        shutil.copy2(item, dest)
                    if prev_sig is None:
                        added += 1
                    state["outputs"][rel_key] = sig

                records.append({
                    "cid": short_id,
                    "path": rel_key,
                    "size_kb": round(dest.stat().st_size / 1024, 1),
                    "mtime": datetime.fromtimestamp(item.stat().st_mtime, TZ_CN).strftime("%Y-%m-%d %H:%M"),
                })

    return added, records


def copy_skill_tree(src_dir: Path, dest_dir: Path) -> int:
    """Copy a skill folder excluding caches, models, and media."""
    count = 0
    for root, dirs, files in os.walk(src_dir):
        root_p = Path(root)
        if is_within(root_p, REPO_ROOT):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_SCAN_DIRS and not d.startswith(".")]
        rel = root_p.relative_to(src_dir)
        target_root = dest_dir / rel
        for fname in files:
            fpath = root_p / fname
            ext = fpath.suffix.lower()
            if ext in SKIP_EXTENSIONS or ext in MEDIA_EXTS:
                continue
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            target_root.mkdir(parents=True, exist_ok=True)
            tpath = target_root / fname
            if ext in TEXT_REDACT_EXTS:
                txt = fpath.read_text(encoding="utf-8", errors="replace")
                tpath.write_text(redact_text(txt), encoding="utf-8")
            else:
                shutil.copy2(fpath, tpath)
            count += 1
    return count


def sync_skills() -> tuple[int, list[dict[str, str]]]:
    """Sync user skills and plugin skills into skills/."""
    skills_root = REPO_ROOT / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, str]] = []

    if USER_SKILLS_DIR.exists():
        for skill in sorted(USER_SKILLS_DIR.iterdir()):
            if not skill.is_dir() or skill.name.startswith("."):
                continue
            dest = skills_root / "user" / skill.name
            n = copy_skill_tree(skill, dest)
            if n > 0:
                records.append({"scope": "user", "name": skill.name, "path": f"user/{skill.name}"})

    if PLUGIN_SKILLS_DIR.exists():
        for plugin in sorted(PLUGIN_SKILLS_DIR.iterdir()):
            if not plugin.is_dir() or plugin.name.endswith(".DISABLED"):
                continue
            pskills = plugin / "skills"
            if not pskills.exists():
                continue
            for skill in sorted(pskills.iterdir()):
                if not skill.is_dir():
                    continue
                dest = skills_root / "plugins" / plugin.name / skill.name
                n = copy_skill_tree(skill, dest)
                if n > 0:
                    records.append({"scope": f"plugin:{plugin.name}", "name": skill.name, "path": f"plugins/{plugin.name}/{skill.name}"})

    return len(records), records


def compress_image_bytes(path: Path) -> tuple[str, bytes]:
    """Compress an image with Pillow (max width 1600px, optimized)."""
    ext = path.suffix.lower()
    with Image.open(path) as img:
        if img.width > 1600:
            ratio = 1600 / img.width
            img = img.resize((1600, max(1, int(img.height * ratio))), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        if ext in {".jpg", ".jpeg", ".bmp", ".tiff"}:
            if img.mode in ("RGBA", "P", "LA"):
                img = img.convert("RGB")
            img.save(buf, format="JPEG", quality=82, optimize=True)
            return path.stem + ".jpg", buf.getvalue()
        elif ext == ".webp":
            img.save(buf, format="WEBP", quality=80, method=6)
            return path.name, buf.getvalue()
        else:
            img.save(buf, format="PNG", optimize=True)
            return path.name, buf.getvalue()


def sync_media(state: dict[str, Any]) -> tuple[int, int, int, list[dict[str, Any]]]:
    """Compress media per conversation and pack into media/<cid_short>.zip."""
    media_dir = REPO_ROOT / "media"
    media_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    total_raw = 0
    total_zip = 0

    if not BRAIN_DIR.exists():
        return 0, 0, 0, []

    for entry in sorted(BRAIN_DIR.iterdir()):
        if not entry.is_dir() or entry.name in EXCLUDE_CIDS:
            continue
        if is_within(entry, REPO_ROOT):
            continue
        cid = entry.name
        short_id = cid[:8]

        media_files: list[Path] = []
        for root, dirs, files in os.walk(entry):
            root_p = Path(root)
            if is_within(root_p, REPO_ROOT):
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in SKIP_SCAN_DIRS]
            for fname in files:
                fp = root_p / fname
                if fp.suffix.lower() in MEDIA_EXTS:
                    media_files.append(fp)

        if not media_files:
            continue

        sig_str = "|".join(f"{fp.relative_to(entry)}:{file_sig(fp)}" for fp in sorted(media_files))
        sig_hash = hashlib.sha256(sig_str.encode("utf-8")).hexdigest()[:16]
        zip_name = f"{short_id}.zip"
        zip_path = media_dir / zip_name

        prev = state["media"].get(cid)
        raw_bytes = sum(fp.stat().st_size for fp in media_files)

        if not (prev and prev.get("sig") == sig_hash and zip_path.exists()):
            tmp_zip = media_dir / f".{short_id}.zip.tmp"
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                for fp in sorted(media_files):
                    rel = fp.relative_to(entry)
                    if fp.suffix.lower() in IMAGE_EXTS:
                        try:
                            new_name, data = compress_image_bytes(fp)
                            arc_name = str(rel.parent / new_name).replace("\\", "/")
                            zf.writestr(arc_name, data)
                            continue
                        except Exception:
                            pass
                    zf.write(fp, arcname=str(rel).replace("\\", "/"))
            tmp_zip.replace(zip_path)
            state["media"][cid] = {"sig": sig_hash, "raw_bytes": raw_bytes}

        zip_bytes = zip_path.stat().st_size
        total_raw += raw_bytes
        total_zip += zip_bytes
        records.append({
            "cid": short_id,
            "zip": zip_name,
            "count": len(media_files),
            "raw_mb": round(raw_bytes / (1024 * 1024), 2),
            "zip_mb": round(zip_bytes / (1024 * 1024), 2),
        })

    return len(records), total_raw, total_zip, records


def rebuild_indexes(
    convs: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    media: list[dict[str, Any]],
    skills: list[dict[str, str]],
) -> None:
    """Rebuild 4-layer markdown indexes."""
    now_str = datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S")

    # 1. conversations/00_索引.md
    c_lines = [
        "# 对话归档索引",
        "",
        f"最后更新：{now_str} | 共 {len(convs)} 个对话",
        "",
        "| 日期 | 对话 ID | 标题摘要 | 消息数 | 模型 | 文件 |",
        "| --- | --- | --- | ---: | --- | --- |",
    ]
    for c in sorted(convs, key=lambda x: x["end"], reverse=True):
        c_lines.append(f"| {c['date']} | `{c['short_id']}` | {c['title'].replace('|', ' ')} | {c['turns']} | {c['models']} | [{c['filename']}]({c['filename']}) |")
    (REPO_ROOT / "conversations" / "00_索引.md").write_text("\n".join(c_lines) + "\n", encoding="utf-8")

    # 2. outputs/00_索引.md
    o_lines = [
        "# 产出物归档索引",
        "",
        f"最后更新：{now_str} | 共 {len(outputs)} 个产出物",
        "",
        "| 对话 ID | 文件路径 | 大小 (KB) | 修改时间 |",
        "| --- | --- | ---: | --- |",
    ]
    for o in sorted(outputs, key=lambda x: x["mtime"], reverse=True):
        o_lines.append(f"| `{o['cid']}` | [{o['path']}]({o['path']}) | {o['size_kb']} | {o['mtime']} |")
    (REPO_ROOT / "outputs" / "00_索引.md").write_text("\n".join(o_lines) + "\n", encoding="utf-8")

    # 3. media/00_索引.md
    m_lines = [
        "# 媒体压缩包索引",
        "",
        f"最后更新：{now_str} | 共 {len(media)} 个媒体包",
        "",
        "| 对话 ID | 压缩包 | 媒体数 | 原始体积 (MB) | 压缩后 (MB) |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for m in sorted(media, key=lambda x: x["cid"]):
        m_lines.append(f"| `{m['cid']}` | [{m['zip']}]({m['zip']}) | {m['count']} | {m['raw_mb']} | {m['zip_mb']} |")
    (REPO_ROOT / "media" / "00_索引.md").write_text("\n".join(m_lines) + "\n", encoding="utf-8")

    # 4. skills/00_索引.md
    s_lines = [
        "# 技能归档索引",
        "",
        f"最后更新：{now_str} | 共 {len(skills)} 个技能",
        "",
        "| 来源 | 技能名称 | 目录 |",
        "| --- | --- | --- |",
    ]
    for s in skills:
        s_lines.append(f"| {s['scope']} | {s['name']} | [{s['path']}]({s['path']}) |")
    (REPO_ROOT / "skills" / "00_索引.md").write_text("\n".join(s_lines) + "\n", encoding="utf-8")

    # Root INDEX.md
    root_lines = [
        "# Antigravity 归档仓库索引",
        "",
        f"最后同步时间：{now_str}",
        "",
        "## 四层归档索引",
        "",
        f"- **对话记录**：[{len(convs)} 份对话](conversations/00_索引.md)",
        f"- **产出物**：[{len(outputs)} 个文件](outputs/00_索引.md)",
        f"- **媒体压缩包**：[{len(media)} 个 zip 包](media/00_索引.md)",
        f"- **技能**：[{len(skills)} 个技能](skills/00_索引.md)",
        "",
    ]
    (REPO_ROOT / "INDEX.md").write_text("\n".join(root_lines), encoding="utf-8")


def check_size_guard() -> int:
    """Verify no file > 95MB and total repo <= 900MB. Returns total bytes."""
    total = 0
    for root, dirs, files in os.walk(REPO_ROOT):
        root_p = Path(root)
        if ".git" in root_p.parts:
            continue
        for fname in files:
            fp = root_p / fname
            sz = fp.stat().st_size
            total += sz
            if sz > MAX_FILE_BYTES:
                raise RuntimeError(f"单文件超限 (>95MB): {fp.relative_to(REPO_ROOT)} ({sz / (1024*1024):.2f} MB)")
    if total > MAX_REPO_BYTES:
        raise RuntimeError(f"仓库总体积超限 (>900MB): {total / (1024*1024):.2f} MB")
    return total


def run_git(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


def git_commit_and_push() -> tuple[bool, str]:
    status = run_git(["status", "--porcelain"])
    if status.returncode != 0:
        return False, f"git status 失败: {status.stderr.strip()}"

    if status.stdout.strip():
        add_res = run_git(["add", "-A"])
        if add_res.returncode != 0:
            return False, f"git add 失败: {add_res.stderr.strip()}"
        ts = datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S")
        commit_res = run_git(["commit", "-m", f"sync: Antigravity archive ({ts})"])
        if commit_res.returncode != 0:
            return False, f"git commit 失败: {commit_res.stderr.strip()}"

    push_res = run_git(["push", "-u", "origin", "main"])
    if push_res.returncode == 0:
        return True, "推送成功 (origin/main)"

    # Fallback 1: use ~/.git-credentials via credential.helper=store
    store_push = run_git(["-c", "credential.helper=", "-c", "credential.helper=store", "push", "-u", "origin", "main"])
    if store_push.returncode == 0:
        return True, "推送成功 (store 凭据)"

    # Fallback 2: Try PAT from env or gh
    pat = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not pat:
        try:
            gh_res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
            if gh_res.returncode == 0 and gh_res.stdout.strip():
                pat = gh_res.stdout.strip()
        except Exception:
            pass

    if pat:
        remote_url = run_git(["remote", "get-url", "origin"]).stdout.strip()
        if remote_url.startswith("https://"):
            auth_url = remote_url.replace("https://", f"https://x-access-token:{pat}@", 1)
            pat_push = run_git(["push", "-u", auth_url, "main"])
            if pat_push.returncode == 0:
                return True, "推送成功 (PAT 重试成功)"
            return False, f"PAT 推送失败: {pat_push.stderr.strip()}"

    return False, f"git push 失败: {store_push.stderr.strip() or push_res.stderr.strip()}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync Antigravity data to local archive repo.")
    parser.add_argument("--push", action="store_true", help="Commit and push to GitHub.")
    args = parser.parse_args()

    state = load_state()
    conv_added, conv_updated, conv_records = sync_conversations(state)
    out_added, out_records = sync_outputs(state)
    skill_count, skill_records = sync_skills()
    media_count, media_raw, media_zip, media_records = sync_media(state)

    rebuild_indexes(conv_records, out_records, media_records, skill_records)
    save_state(state)

    try:
        total_bytes = check_size_guard()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    push_ok = None
    push_msg = "未请求推送 (--push 未开启)"
    if args.push:
        push_ok, push_msg = git_commit_and_push()

    summary = {
        "conversations_added": conv_added,
        "conversations_updated": conv_updated,
        "conversations_total": len(conv_records),
        "outputs_added": out_added,
        "outputs_total": len(out_records),
        "skills_synced": skill_count,
        "media_zips": media_count,
        "media_raw_mb": round(media_raw / (1024 * 1024), 2),
        "media_zip_mb": round(media_zip / (1024 * 1024), 2),
        "repo_total_mb": round(total_bytes / (1024 * 1024), 2),
        "push_ok": push_ok,
        "push_msg": push_msg,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if (not args.push or push_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
