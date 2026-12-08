<?php
/* Run on an IPv4 DEV appliance with the local access portal configured. */
require_once '/usr/local/pkg/kontrol_id.inc';
$settings = kontrol_id_get_settings();
$settings['access_enable'] = 'on';
$settings['enable'] = 'on';
foreach (['transparent'=>true, 'explicit_identity'=>false] as $mode=>$direct) {
	$settings['access_mode'] = $mode;
	$runtime = kontrol_id_access_runtime($settings);
	if ($runtime['allow_direct'] !== $direct) {
		throw new RuntimeException("Unexpected controller policy for {$mode}");
	}
	foreach (['rule','filter'] as $hook) {
		$rules = kontrol_id_access_rules($hook, $settings);
		if (str_contains($rules, KID_ACCESS_DIRECT_LABEL) !== $direct || (!$direct && $rules !== '')) {
			throw new RuntimeException("Unexpected direct pass in {$mode} / {$hook}");
		}
	}
	$early = kontrol_id_access_rules('pfearly', $settings);
	foreach (explode("\n", $early) as $line) {
		if (str_starts_with($line, 'anchor ') ||
		    (str_starts_with($line, 'pass ') && !str_contains($line, 'from <KID_ACCESS_PENDING>'))) {
			throw new RuntimeException("Unscoped portal decision in {$mode}");
		}
	}
	if (!str_contains(kontrol_id_access_rules('nat', $settings), 'KID_ACCESS_CAPTURE')) {
		throw new RuntimeException("Missing captive discovery in {$mode}");
	}
}
echo "Explicit and transparent portal egress rules passed.\n";
