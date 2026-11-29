#!/usr/bin/env bash
# AWG-Relay installer: preserve configuration and existing firewall services.
set -euo pipefail
version=1.0.1
repo=https://github.com/dagmagnat/AWG-Relay
local_only=0
skip_deps=0
while (($#)); do
  case "$1" in
    --local) local_only=1; shift ;;
    --skip-deps) skip_deps=1; shift ;;
    --version) version=${2#v}; shift 2 ;;
    --help) echo 'sudo bash install.sh [--local] [--version 1.0.1] [--skip-deps]'; exit 0 ;;
    *) echo "Неизвестный параметр: $1" >&2; exit 1 ;;
  esac
done
[[ $EUID == 0 ]] || { echo 'Запустите через sudo/root.' >&2; exit 1; }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
[[ -f /etc/os-release ]] || exit 1
# shellcheck disable=SC1091
source /etc/os-release
[[ ${ID:-} == debian || ${ID:-} == ubuntu ]] || { echo 'Поддерживаются Debian и Ubuntu с systemd.' >&2; exit 1; }
command -v systemctl >/dev/null
if (( ! skip_deps )); then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 iptables iproute2 conntrack procps curl ca-certificates
fi
work=$(mktemp -d /tmp/awg-relay-install.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -f $here/src/awg_relay.py ]]; then
  source_dir=$here
else
  (( ! local_only )) || { echo 'Исходники не найдены рядом с install.sh.' >&2; exit 1; }
  asset=AWG-Relay-$version.tar.gz
  for name in "$asset" SHA256SUMS; do
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --connect-timeout 15 --max-time 90 "$repo/releases/download/v$version/$name" -o "$work/$name"
  done
  (cd "$work"; awk -v name="$asset" '$2 == name {print}' SHA256SUMS > selected.sha256; \
    test -s selected.sha256; sha256sum -c selected.sha256)
  mkdir "$work/source"
  tar -xzf "$work/$asset" -C "$work/source"
  source_dir=$work/source
fi
test -s "$source_dir/src/awg_relay.py"
for command in python3 iptables iptables-save iptables-restore ip conntrack ss sysctl; do command -v "$command" >/dev/null; done
PYTHONPYCACHEPREFIX="$work/pycache" python3 -m py_compile "$source_dir/src/awg_relay.py"
base=/usr/local/lib/awg-relay
existing=0
active=1
if [[ -f $base/VERSION ]]; then existing=1; systemctl is-active --quiet awg-relay.service || active=0; fi
if [[ -e $base && ! -f $base/VERSION ]]; then echo 'Каталог назначения не принадлежит AWG-Relay.' >&2; exit 1; fi
if [[ -e /usr/local/bin/awg-relay ]] && ! grep -q 'AWG-Relay' /usr/local/bin/awg-relay; then
  echo 'Команда awg-relay уже занята другим проектом.' >&2; exit 1
fi
backup=/var/lib/awg-relay/install-backups/$(date -u +%Y%m%dT%H%M%S)-$$
install -d -m 0700 "$backup" /etc/awg-relay /var/lib/awg-relay
for f in awg_relay.py uninstall.sh VERSION; do [[ ! -f $base/$f ]] || cp -a "$base/$f" "$backup/$f"; done
[[ ! -f /usr/local/bin/awg-relay ]] || cp -a /usr/local/bin/awg-relay "$backup/awg-relay"
install -d -m 0755 "$base"
install -m 0755 "$source_dir/src/awg_relay.py" "$base/awg_relay.py.new"
install -m 0755 "$source_dir/awg-relay" /usr/local/bin/awg-relay.new
install -m 0755 "$source_dir/uninstall.sh" "$base/uninstall.sh.new"
mv "$base/awg_relay.py.new" "$base/awg_relay.py"
mv "$base/uninstall.sh.new" "$base/uninstall.sh"
mv /usr/local/bin/awg-relay.new /usr/local/bin/awg-relay
install -m 0644 "$source_dir/VERSION" "$base/VERSION"
for name in awg-relay.service awg-relay-refresh.service awg-relay-refresh.timer; do
  [[ ! -f /etc/systemd/system/$name ]] || cp -a /etc/systemd/system/"$name" "$backup/$name"
  install -m 0644 "$source_dir/systemd/$name" /etc/systemd/system/"$name"
done
systemctl daemon-reload
if (( active )) && ! awg-relay apply; then
  for f in awg_relay.py uninstall.sh VERSION; do
    if [[ -f $backup/$f ]]; then cp -a "$backup/$f" "$base/$f"; else rm -f "$base/$f"; fi
  done
  if [[ -f $backup/awg-relay ]]; then cp -a "$backup/awg-relay" /usr/local/bin/awg-relay; else rm -f /usr/local/bin/awg-relay; fi
  for name in awg-relay.service awg-relay-refresh.service awg-relay-refresh.timer; do
    if [[ -f $backup/$name ]]; then cp -a "$backup/$name" /etc/systemd/system/"$name"; else rm -f /etc/systemd/system/"$name"; fi
  done
  systemctl daemon-reload
  if (( ! existing )); then rmdir "$base" 2>/dev/null || true; fi
  echo "Ошибка применения. Предыдущие файлы, если были, восстановлены: $backup" >&2
  exit 1
fi
if (( ! existing )); then systemctl enable awg-relay.service awg-relay-refresh.timer; fi
if (( active )); then systemctl start awg-relay.service awg-relay-refresh.timer; fi
echo 'Установлено. Выполните sudo awg-relay или sudo awg-relay add --help.'
