#!/bin/sh
set -eu
. "$(dirname "$0")/../files/Kontrol-repo-profile.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for pair in Default: Upgrade:-upgrade Previous:-previous Backport:-backport; do
	name=${pair%:*}
	path="$tmp/Kontrol-repo${pair#*:}.conf"
	touch "$path"
	test "$(kontrol_repo_profile "$tmp" Kontrol "$name")" = "$path"
	test "$(kontrol_repo_profile "$tmp" Kontrol "$path")" = "$path"
done
for bad in "" ../Upgrade UPGRADE "Upgrade " "$tmp/../Kontrol-repo.conf" /etc/passwd "Upgrade;exit"; do
	if kontrol_repo_profile "$tmp" Kontrol "$bad"; then exit 1; fi
done
rm "$tmp/Kontrol-repo-upgrade.conf"
if kontrol_repo_profile "$tmp" Kontrol Upgrade; then exit 1; fi
ln -s "$tmp/Kontrol-repo.conf" "$tmp/Kontrol-repo-upgrade.conf"
if kontrol_repo_profile "$tmp" Kontrol Upgrade; then exit 1; fi
echo '2.9.0 profile resolution PASS'
