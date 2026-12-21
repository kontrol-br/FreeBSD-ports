#!/bin/sh
set -eu
src=$(dirname "$0")/../files/Kontrol-upgrade
KONTROL_UPGRADE_FUNCTIONS_ONLY=1 . "$src"
product=Kontrol
pkg_prefix=Kontrol-pkg-
v=0.6.0_5
actions=0
_pkg() {
	case "$1:$2" in
	query:-a) printf '%s\n' other Kontrol-pkg-Cron Kontrol-pkg-Kontrol-ID Kontrol-pkg-Removed Kontrol-pkg-Newer ;;
	rquery:-U) case "$5" in
		-a) printf '%s\n' other Kontrol-pkg-Cron Kontrol-pkg-Kontrol-ID Kontrol-pkg-Newer ;;
		%v) echo 0.6.0_6 ;;
		*) return 1 ;; esac ;;
	query:%v) case "$3" in
		Kontrol-pkg-Kontrol-ID) echo "$v" ;;
		Kontrol-pkg-Newer) echo 0.6.0_7 ;;
		*) echo 0.6.0_6 ;; esac ;;
	version:-t) pkg-static version -t "$3" "$4" ;;
	*) return 1 ;;
	esac
}
_exec() {
	[ "$1" = 'pkg_static upgrade -U -r Kontrol Kontrol-pkg-Kontrol-ID' ] || exit 1
	actions=$((actions+1))
	[ "$actions" -gt 1 ] || return 1
	v=0.6.0_6
}
if upgrade_cached_addons; then exit 1; fi
upgrade_cached_addons
upgrade_cached_addons
test "$actions" = 2
echo "same ABI add-on upgrade, error propagation and retry: PASS"
