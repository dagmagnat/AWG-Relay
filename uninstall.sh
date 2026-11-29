#!/usr/bin/env bash
# AWG-Relay removal. Keep configuration unless --purge is explicitly selected.
set -euo pipefail
yes=0; purge=0
for arg in "$@"; do case "$arg" in --yes) yes=1;; --purge) purge=1;; *) echo 'uninstall [--yes] [--purge]' >&2; exit 1;; esac; done
[[ $EUID == 0 ]] || { echo 'Нужны права root.' >&2; exit 1; }
base=/usr/local/lib/awg-relay
[[ $(readlink -f "$base") == "$base" && -f $base/VERSION ]] || { echo 'Не найден установленный AWG-Relay.' >&2; exit 1; }
if (( ! yes )); then read -r -p 'Удалить AWG-Relay и его правила? Введите REMOVE: ' answer; [[ $answer == REMOVE ]] || exit 1; fi
systemctl disable --now awg-relay-refresh.timer
systemctl stop awg-relay-refresh.service
systemctl disable --now awg-relay.service
python3 "$base/awg_relay.py" stop
rm -f /etc/systemd/system/awg-relay.service /etc/systemd/system/awg-relay-refresh.service /etc/systemd/system/awg-relay-refresh.timer
systemctl daemon-reload
rm -f /usr/local/bin/awg-relay
rm -rf -- "$base"
if (( purge )); then
  for dir in /etc/awg-relay /var/lib/awg-relay; do
    [[ ! -e $dir || $(readlink -f "$dir") == "$dir" ]] || { echo "Не удаляю ссылку: $dir" >&2; exit 1; }
  done
  rm -rf -- /etc/awg-relay /var/lib/awg-relay
fi
echo 'AWG-Relay удалён. Чужие правила не очищались; ip_forward не отключался.'
(( purge )) || echo 'Настройки и резервные копии сохранены в /etc/awg-relay и /var/lib/awg-relay.'
