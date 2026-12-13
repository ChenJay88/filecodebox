#!/bin/sh
# 一键更新 wjkdg：备份数据 -> 拉新代码 -> 重建容器（数据卷保留）
set -e
cd "$(dirname "$0")"
echo "当前版本: $(cat VERSION 2>/dev/null || echo unknown)"
TS=$(date +%Y%m%d%H%M%S)
mkdir -p backups
for d in data; do
  [ -e "$d" ] && tar -czf "backups/pre-update-$TS-$(echo $d | tr / _).tar.gz" "$d" 2>/dev/null || true
done
echo "已备份到 backups/pre-update-$TS-*.tar.gz"
if [ -d .git ]; then
  git stash push -m "pre-update-$TS" --include-untracked >/dev/null 2>&1 || true
  git pull --ff-only
else
  echo "非 git 目录：请手动下载最新代码覆盖（保留 data），然后 docker compose up -d --build"
  exit 1
fi
docker compose up -d --build
echo "更新完成，版本: $(cat VERSION)"
