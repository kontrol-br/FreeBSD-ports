#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PORT=${HERE}/..
MAKEFILE=${PORT}/Makefile
INSTALL=${PORT}/files/pkg-install.in

grep -Fq 'PORTREVISION=' "${MAKEFILE}"
grep -Fq 'Kontrol-upgrade>=2.9.0_16:sysutils/pfSense-upgrade' "${MAKEFILE}"
grep -Fq 'PKG_REPO_VERSION_UPGRADE is required' "${MAKEFILE}"
grep -Fq 'PKG_REPO_OSMAJOR_UPGRADE is required' "${MAKEFILE}"
grep -Fq 'PKG_REPO_OSVERSION_UPGRADE is required' "${MAKEFILE}"
grep -Fq 'PFSENSE_PKG_SET_VERSION=' "${MAKEFILE}"
grep -Fq 'Kontrol-repo-upgrade.target' "${MAKEFILE}"

# Shipping the maintenance revision must not advertise an unfinished target.
default_repos=$(awk -F= '/^PFSENSE_REPOS\?=/{print $2; exit}' "${MAKEFILE}")
case " ${default_repos} " in
	*' Kontrol-repo-upgrade '*) echo 'upgrade channel enabled by default' >&2; exit 1 ;;
	*' Kontrol-repo-previous '*) echo 'retired channel enabled by default' >&2; exit 1 ;;
esac
grep -Fq ':NKontrol-repo-previous}' "$MAKEFILE"

for suffix in conf descr abi altabi target; do
	test -s "${PORT}/files/Kontrol-repo-upgrade.${suffix}"
done
grep -Fq 'signature_policy=fingerprints' "${PORT}/files/Kontrol-repo-upgrade.target"
grep -Fq 'write_config("Normalize package repository after Kontrol-repo update.")' "${INSTALL}"
grep -Fq 'mv -f "${PKG_CONF_TMP}" "${PKG_CONF}"' "${INSTALL}"

# Reproduce an in-place local package reinstall, including stale files.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^retire_previous_profile()/,/^}/p' "$INSTALL" > "$tmp/cleanup"
. "$tmp/cleanup"
base="$tmp/Kontrol-repo"
for channel in previous backport; do
	for ext in conf descr abi altabi osversion; do
		sed -e 's/%%PKG_REPO_BRANCH_BACKPORT%%/v2_7_2/g' \
		    -e 's/%%PKG_REPO_BRANCH_PREVIOUS%%/v2_8_1/g' \
		    -e 's/%%SIGNATURE_TYPE%%/fingerprints/g' \
		    "$PORT/files/Kontrol-repo-$channel.$ext" > "$base-$channel.$ext"
	done
done
cp "$base-previous.conf" "$tmp/stock"
echo '# administrator override' >> "$base-previous.conf"
retire_previous_profile "$base"
grep -q 'administrator override' "$base-previous.conf"
rm "$base-previous.conf"
ln -s "$tmp/stock" "$base-previous.conf"
retire_previous_profile "$base"
test -L "$base-previous.conf"
rm "$base-previous.conf"
cp "$tmp/stock" "$base-previous.conf"
retire_previous_profile "$base"
retire_previous_profile "$base"
for ext in conf descr abi altabi osversion; do
	test ! -e "$base-previous.$ext"
	test -s "$base-backport.$ext"
done

echo 'upgrade-channel tests: PASS'
