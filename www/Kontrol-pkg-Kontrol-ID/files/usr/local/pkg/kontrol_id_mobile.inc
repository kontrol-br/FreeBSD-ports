<?php
/* Separate explicit proxy port for interactive portal sessions. */
const KONTROL_ID_MOBILE_PAC = '/var/etc/kontrol-id-mobile.pac';

function kontrol_id_mobile_enabled($settings) {
	return ($settings['enable'] ?? '') === 'on' && ($settings['access_mode'] ?? '') === 'explicit_identity'
		&& ($settings['mobile_listener'] ?? '') === 'on';
}

function kontrol_id_mobile_interface_options() {
	$choices = array();
	foreach (kontrol_id_wpad_interface_catalog() as $name => $entry) {
		$choices[] = array('name'=>$entry['description'], 'value'=>$name);
	}
	return $choices;
}

function kontrol_id_mobile_endpoint($settings) {
	if (!kontrol_id_mobile_enabled($settings)) { return null; }
	$interface = $settings['mobile_interface'] ?? '';
	$entry = kontrol_id_wpad_interface_catalog()[$interface] ?? null;
	$port = $settings['mobile_port'] ?? '';
	if (!$entry || !ctype_digit((string)$port) || $port < 1024 || $port > 65535) {
		throw new Exception('Select an internal IPv4 interface and a mobile proxy port between 1024 and 65535.');
	}
	$bits = get_interface_subnet($interface);
	if (!ctype_digit((string)$bits) || $bits < 1 || $bits > 32) {
		throw new Exception('The mobile interface requires a configured IPv4 subnet.');
	}
	$portal = kontrol_id_access_enabled($settings) ? kontrol_id_access_portal_url($settings) : kontrol_id_portal_url();
	if (!empty($settings['portal_url']) || parse_url($portal, PHP_URL_SCHEME) !== 'https') {
		throw new Exception('Use the local HTTPS login portal for the mobile listener.');
	}
	return array('interface'=>$interface, 'ip'=>$entry['ip'], 'port'=>(int)$port, 'portal'=>$portal,
		'network'=>gen_subnet($entry['ip'], (int)$bits).'/'.$bits);
}

function kontrol_id_mobile_pac($endpoint) {
	$host = json_encode(strtolower(parse_url($endpoint['portal'], PHP_URL_HOST)), JSON_THROW_ON_ERROR);
	$proxy = json_encode('PROXY '.$endpoint['ip'].':'.$endpoint['port'], JSON_THROW_ON_ERROR);
	return "function FindProxyForURL(url, host) {\n    if (host.toLowerCase() === {$host}) return \"DIRECT\";\n    return {$proxy};\n}\n";
}

function kontrol_id_mobile_pac_content($settings, $endpoint) {
	$encoded = $settings['mobile_pac'] ?? '';
	if ($encoded === '') {
		return kontrol_id_mobile_pac($endpoint);
	}
	$content = base64_decode($encoded, true);
	if ($content === false || $content === '') {
		throw new RuntimeException('Unable to read the saved mobile PAC. Generate the recommended PAC or enter a new one.');
	}
	return $content;
}

/* Saving from WPAD and regenerating after General/restore share one writer. */
function kontrol_id_mobile_apply_pac(?string $edit = null) {
	$lock = try_lock('kontrol-id-mobile-pac');
	if (!$lock) {
		throw new RuntimeException('Another mobile PAC update is in progress. Try again.');
	}
	try {
		config_read_file();
		$settings = kontrol_id_get_settings();
		$endpoint = kontrol_id_mobile_endpoint($settings);
		if (!$endpoint) {
			if ($edit !== null) {
				throw new RuntimeException('Enable the mobile proxy listener before applying a PAC.');
			}
			if (is_file(KONTROL_ID_MOBILE_PAC) && !unlink(KONTROL_ID_MOBILE_PAC)) {
				throw new RuntimeException('Unable to remove the inactive mobile PAC.');
			}
			return;
		}

		$content = $edit ?? kontrol_id_mobile_pac_content($settings, $endpoint);
		$current = is_file(KONTROL_ID_MOBILE_PAC) ? file_get_contents(KONTROL_ID_MOBILE_PAC) : false;
		if ($edit === null && $current === $content) {
			return;
		}
		$content = kontrol_id_wpad_validate_pac($content);
		$path = 'installedpackages/kontrolid/config/0/mobile_pac';
		$previous = $settings['mobile_pac'] ?? '';
		$changed = false;
		if ($edit !== null) {
			// The recommended script continues to follow changes to the listener and portal.
			$recommended = kontrol_id_mobile_pac($endpoint);
			$is_default = rtrim($content, "\n") === rtrim($recommended, "\n");
			if ($is_default) { $content = $recommended; }
			$saved = $is_default ? '' : base64_encode($content);
			$changed = $saved !== $previous;
			if ($changed) {
				config_set_path($path, $saved);
				$result = write_config('Kontrol-ID mobile PAC updated.');
				if ($result === false || $result === -1) {
					config_set_path($path, $previous);
					throw new RuntimeException('Unable to save the mobile PAC configuration.');
				}
			}
		}
		try {
			if ($current !== $content) {
				kontrol_id_atomic_write(KONTROL_ID_MOBILE_PAC, $content, 0644, 'wheel');
			}
		} catch (Throwable $error) {
			if ($changed) {
				config_set_path($path, $previous);
				$result = write_config('Kontrol-ID mobile PAC restored after a file update error.');
				if ($result === false || $result === -1) {
					throw new RuntimeException('The active file was preserved. Check the mobile PAC configuration before applying again.', 0, $error);
				}
			}
			throw $error;
		}
	} finally {
		unlock($lock);
	}
}

function kontrol_id_mobile_nginx($endpoint) {
	if (!$endpoint) { return ''; }
	return "\t\tlocation = /cel.pac {\n".
		"\t\t\tallow {$endpoint['network']};\n\t\t\tdeny all;\n".
		"\t\t\tdefault_type application/x-ns-proxy-autoconfig;\n".
		"\t\t\tadd_header Cache-Control \"no-store\" always;\n".
		"\t\t\talias ".KONTROL_ID_MOBILE_PAC.";\n\t\t}\n";
}
