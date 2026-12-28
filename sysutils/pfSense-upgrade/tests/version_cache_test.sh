#!/bin/sh

set -eu

SCRIPT=${1:-$(dirname "$0")/../files/Kontrol-repo-setup}
INSTALLER=${2:-$(dirname "$0")/../../pfSense-repo/files/pkg-install.in}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/Kontrol-version-cache.XXXXXX")
trap 'rm -rf "${tmp}"' EXIT HUP INT TERM

sed -n '/^invalidate_version_cache()/,/^}/p' "${SCRIPT}" > "${tmp}/function"
[ -s "${tmp}/function" ]
. "${tmp}/function"

PRODUCT=Kontrol
VERSION_CACHE_DIR=${tmp}
dbdir=""
touch "${tmp}/Kontrol_version" "${tmp}/Kontrol_version.rc"
invalidate_version_cache
[ ! -e "${tmp}/Kontrol_version" ]
[ ! -e "${tmp}/Kontrol_version.rc" ]

# Isolated/destdir calls must not invalidate the running system cache.
touch "${tmp}/Kontrol_version" "${tmp}/Kontrol_version.rc"
dbdir=${tmp}/isolated-db
invalidate_version_cache
[ -e "${tmp}/Kontrol_version" ]
[ -e "${tmp}/Kontrol_version.rc" ]

# The repository package must also invalidate both files after installation.
grep -q '%%PRODUCT_NAME%%_version"' "${INSTALLER}"
grep -q '%%PRODUCT_NAME%%_version.rc"' "${INSTALLER}"

# The WebGUI uses -c, while rc.update_pkg_metadata uses -C. Exercise
# the real parser in isolation without running the upgrade initialization.
UPGRADE=$(dirname "$SCRIPT")/Kontrol-upgrade
sed -n '/^while getopts /,/^done$/p' "$UPGRADE" > "$tmp/parser"
test -s "$tmp/parser"
parse() (
	action=""
	OPTIND=1
	usage() { :; }
	. "$tmp/parser"
	test "$action" = check
)
parse -c
parse -C
if parse -uC || parse -Ci example; then exit 1; fi

# A mirror may lag behind the installed revision. The status check must
# leave the newer profile package alone, including the upgrade marker.
sed -n '/^pkg_upgrade_repo()/,/^}/p' "$UPGRADE" > "$tmp/repo-check"
. "$tmp/repo-check"
(
	action=check
	product=Kontrol
	reinstall_pkg=""
	NEW_MAJOR=""
	compare_pkg_version() {
		case "$1" in pkg) echo "=" ;; Kontrol-repo) echo ">" ;; *) exit 1 ;; esac
	}
	cp() { exit 1; }
	_exec() { exit 1; }
	pkg_upgrade_repo
)

echo "version cache and check mode tests: PASS"
