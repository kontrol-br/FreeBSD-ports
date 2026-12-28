# Shared by repo-setup, the upgrade transaction and the repo package.
# The 2.9.0 GUI saves a label. Older installations store an absolute path.
# Only resolve shipped labels here. Let callers handle custom/Plus profiles.
kontrol_repo_profile() {
	local dir="$1" product="$2" choice="$3" profile
	case "$choice" in
		Default|default) profile="$dir/$product-repo.conf" ;;
		Upgrade|upgrade) profile="$dir/$product-repo-upgrade.conf" ;;
		Previous|previous) profile="$dir/$product-repo-previous.conf" ;;
		Backport|backport) profile="$dir/$product-repo-backport.conf" ;;
		"$dir/$product-repo.conf"|"$dir/$product-repo-upgrade.conf"|\
		"$dir/$product-repo-previous.conf"|"$dir/$product-repo-backport.conf")
			profile="$choice" ;;
		*) return 1 ;;
	esac
	[ -f "$profile" ] && [ ! -L "$profile" ] || return 1
	printf '%s\n' "$profile"
}
