#!/bin/sh
# 一键更新 wjkdg：备份数据 -> 拉新代码 -> 恢复数据 -> 重建容器（数据卷保留）
set -e
# 从临时副本运行，避免 git pull 覆盖 update.sh 本身时脚本读到一半错乱
if [ -z "${UPDATE_REEXEC:-}" ]; then
  SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  TMP=$(mktemp "${TMPDIR:-/tmp}/wjkdg-update-XXXXXX.sh")
  cp "$0" "$TMP"
  UPDATE_REEXEC=1 UPDATE_DIR="$SELF_DIR" exec sh "$TMP" "$@"
fi
cd "$UPDATE_DIR"
DATA_DIRS="data"
echo "当前版本: $(cat VERSION 2>/dev/null || echo unknown)"
TS=$(date +%Y%m%d%H%M%S)
mkdir -p backups
chmod 700 backups 2>/dev/null || true
for d in $DATA_DIRS; do
  if [ -e "$d" ]; then
    # data/ is 700/600 owned by container uid 10001: a non-root host user
    # cannot read it. Fail early with a clear message instead of tar errors.
    if [ "$(id -u)" != "0" ] && [ ! -r "$d" ]; then
      echo "$d 不可读（容器非 root 10001 属主、权限 700）：请用 sudo ./update.sh 运行" >&2
      exit 1
    fi
    tar -czf "backups/pre-update-$TS-$(echo "$d" | tr / _).tar.gz" "$d"
  fi
done
chmod 600 backups/pre-update-"$TS"-*.tar.gz 2>/dev/null || true
echo "已备份到 backups/pre-update-$TS-*.tar.gz"
if [ ! -d .git ]; then
  echo "非 git 目录：已备份数据，请手动下载最新代码覆盖（保留 data 和 backups），然后运行 docker compose build && docker compose up -d --remove-orphans"
  exit 1
fi
git rev-parse HEAD > "backups/pre-update-$TS.commit" 2>/dev/null || true
# 只暂存数据目录以外的本地改动；未跟踪文件（图片、backups 等）不动
EXCLUDES=""
for d in $DATA_DIRS; do EXCLUDES="$EXCLUDES :(exclude)$d"; done
STASHED=0
# shellcheck disable=SC2086
if [ -n "$(git status --porcelain --untracked-files=no -- . $EXCLUDES)" ]; then
  # shellcheck disable=SC2086
  git stash push -m "pre-update-$TS" -- . $EXCLUDES >/dev/null
  STASHED=1
fi
# 数据目录里被 git 跟踪的文件（如 config/config.php）先还原，备份已留底，
# 否则上游改了同一文件时 pull 会被本地配置挡住
for d in $DATA_DIRS; do git checkout -- "$d" 2>/dev/null || true; done
if ! git pull --ff-only; then
  echo "拉取失败，正在恢复数据目录；本地改动如有暂存可用 git stash list 查看" >&2
  for d in $DATA_DIRS; do
    f="backups/pre-update-$TS-$(echo "$d" | tr / _).tar.gz"
    [ -f "$f" ] && tar -xzf "$f"
  done
  exit 1
fi
# 恢复用户数据（后台改的账号/密码/设置、图片、日志都在这里，不能被新代码覆盖）
for d in $DATA_DIRS; do
  f="backups/pre-update-$TS-$(echo "$d" | tr / _).tar.gz"
  [ -f "$f" ] && tar -xzf "$f"
done
# Restored files must belong to the container's non-root uid/gid 10001,
# otherwise the app cannot read its DB (700/600) after the rebuild.
if [ "$(id -u)" = "0" ]; then
  for d in $DATA_DIRS; do
    [ -e "$d" ] && chown -R 10001:10001 "$d"
  done
else
  echo "警告：非 root 运行，未修复 data 属主；如容器起不来请执行 sudo chown -R 10001:10001 data" >&2
fi
if [ "$STASHED" = 1 ]; then
  if ! git stash pop; then
    echo "本地代码改动与新版本冲突，已保留在 git stash 中。先解决冲突，再手动运行 docker compose build && docker compose up -d --remove-orphans" >&2
    exit 1
  fi
fi
if docker compose version >/dev/null 2>&1; then
  DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  DC="docker-compose"
else
  echo "代码已更新到 $(cat VERSION 2>/dev/null || echo unknown)，但未找到 docker compose，请手动构建启动" >&2
  exit 1
fi
$DC build && $DC up -d --remove-orphans
# 只保留最近 5 套备份
ls -t backups/pre-update-*.tar.gz 2>/dev/null | tail -n +6 | xargs -r rm -f
ls -t backups/pre-update-*.commit 2>/dev/null | tail -n +6 | xargs -r rm -f
echo "更新完成，版本: $(cat VERSION 2>/dev/null || echo unknown)"
