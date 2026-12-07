<?php

function kontrol_id_iot_rows($settings) {
	$encoded = $settings['iot_devices'] ?? '';
	if ($encoded === '') { return array(); }
	$rows = json_decode((string)base64_decode($encoded, true), true, 32, JSON_THROW_ON_ERROR);
	if (!is_array($rows) || !array_is_list($rows)) { throw new Exception('Invalid device registry.'); }
	return $rows;
}

function kontrol_id_iot_interfaces($settings) {
	require_once('interfaces.inc');
	$names = array_flip(explode(',', kontrol_id_normalize_interfaces($settings['intercept_interfaces'])));
	$interfaces = array_intersect_key(get_configured_interface_with_descr(), $names);
	unset($interfaces['wan']);
	return $interfaces;
}

function kontrol_id_iot_context($settings) {
	$interfaces = array();
	foreach (kontrol_id_iot_interfaces($settings) as $name => $label) {
		$real = convert_friendly_interface_to_real_interface_name($name);
		$local = get_interface_ip($name);
		$bits = get_interface_subnet($name);
		if (!is_ipaddrv4($local) || !ctype_digit((string)$bits) || $bits < 1 || $bits > 31 ||
		    !preg_match('/^[a-zA-Z0-9_.]+$/D', (string)$real)) { continue; }
		$interfaces[$name] = array('real'=>$real, 'local'=>$local, 'bits'=>(int)$bits);
	}
	return array('interfaces'=>$interfaces, 'groups'=>kontrol_id_e2guardian_group_options(),
		'unknown'=>strtolower($settings['unknown_user']),
		'bypass'=>kontrol_id_transparent_mode($settings)
			? kontrol_id_quic_bypass_addresses($settings['bypass_sources']) : array());
}

function kontrol_id_iot_validate($row, $context) {
	$name = $row['name'] ?? '';
	$ip = $row['ip'] ?? '';
	$group = $row['group'] ?? '';
	if (!preg_match('/^[a-z][a-z0-9._-]{0,62}$/D', $name) || $name === $context['unknown']) {
		throw new Exception('Enter a unique device ID starting with a letter.');
	}
	if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
	    kontrol_id_access_contains($ip, array('0.0.0.0/8','127.0.0.0/8','169.254.0.0/16','224.0.0.0/3'))) {
		throw new Exception('Enter a single reserved unicast IPv4 address.');
	}
	$if = $context['interfaces'][$row['interface'] ?? ''] ?? null;
	if (!$if || !kontrol_id_access_contains($ip, array($if['local'].'/'.$if['bits']))) {
		throw new Exception('The address must belong to the selected proxy interface subnet.');
	}
	$hostbits = 0xffffffff >> $if['bits'];
	$host = ip2long($ip) & $hostbits;
	if (in_array($ip, array_column($context['interfaces'], 'local'), true) ||
	    ($if['bits'] < 31 && ($host === 0 || $host === $hostbits))) {
		throw new Exception('Choose a device address, distinct from the interface, network and broadcast addresses.');
	}
	if (kontrol_id_access_contains($ip, $context['bypass'])) {
		throw new Exception('This device is included in Bypass Source Addresses. Remove that bypass first.');
	}
	if (!isset($context['groups'][$group]) || preg_match('/[\x00-\x1f\x7f]/', $group)) {
		throw new Exception('Select an existing policy group.');
	}
	$note = $row['description'] ?? '';
	if (strlen($note) > 160 || preg_match('/[\x00-\x1f\x7f]/', $note)) {
		throw new Exception('Use a single-line description of up to 160 bytes.');
	}
	return $if;
}

function kontrol_id_iot_active($settings) {
	if (($settings['enable'] ?? '') !== 'on' || !kontrol_id_endpoint_identity_mode($settings)) { return array(); }
	$rows = kontrol_id_iot_rows($settings);
	if (!$rows) { return array(); }
	$context = kontrol_id_iot_context($settings);
	$active = array();
	foreach ($rows as $row) {
		try { $if = kontrol_id_iot_validate($row, $context); }
		catch (Throwable $e) { continue; } // Stale interface or policy: normal identification applies.
		$active[$row['ip']] = array_merge($row, $if);
	}
	return $active;
}

function kontrol_id_iot_write($active) {
	$tsv = '';
	foreach ($active as $ip=>$row) {
		$tsv .= implode("\t", array($ip,$row['local'],$row['name'],$row['group'])) . "\n";
	}
	kontrol_id_atomic_write('/var/etc/kontrol-id/iot-devices.tsv', $tsv, 0640, 'proxy');
}

function kontrol_id_iot_save($post) {
	$lock = fopen('/var/run/kontrol-id-iot.lock', 'c');
	if (!$lock || !flock($lock, LOCK_EX)) { throw new Exception('Unable to lock the device registry.'); }
	try {
		if (!config_read_file(false, false)) { throw new Exception('Unable to read the current configuration.'); }
		$settings = kontrol_id_get_settings();
		if (!hash_equals(hash('sha256', $settings['iot_devices']), (string)($post['revision'] ?? ''))) {
			throw new Exception('The device registry changed. Reload this page before saving.');
		}
		$rows = kontrol_id_iot_rows($settings);
		$original = (string)($post['original'] ?? '');
		$idx = array_search($original, array_column($rows, 'ip'), true);
		if ($original !== '' && $idx === false) { throw new Exception('Device no longer exists.'); }
		if ($idx !== false) { unset($rows[$idx]); }
		if (isset($post['delete'])) {
			if ($idx === false) { throw new Exception('Select a device to remove.'); }
		} else {
			$row = array();
			foreach (array('name','ip','interface','group','description') as $key) {
				if (!is_string($post[$key] ?? '')) { throw new Exception('Invalid device field.'); }
				$row[$key] = trim($post[$key] ?? '');
			}
			$row['name'] = strtolower($row['name']);
			kontrol_id_iot_validate($row, kontrol_id_iot_context($settings));
			if (in_array($row['name'], array_column($rows,'name'), true) ||
			    in_array($row['ip'], array_column($rows,'ip'), true)) {
				throw new Exception('This device ID or IPv4 address is already registered.');
			}
			$rows[] = $row;
		}
		$path = 'installedpackages/kontrolid/config/0/iot_devices';
		$previous = $settings['iot_devices'];
		$settings['iot_devices'] = $rows ? base64_encode(json_encode(array_values($rows), JSON_THROW_ON_ERROR)) : '';
		config_set_path($path, $settings['iot_devices']);
		write_config('Kontrol-ID device registration updated.');
		try { kontrol_id_iot_write(kontrol_id_iot_active($settings)); }
		catch (Throwable $e) {
			config_set_path($path, $previous);
			write_config('Kontrol-ID device registry restored after apply failed.');
			$settings['iot_devices'] = $previous;
			kontrol_id_iot_write(kontrol_id_iot_active($settings));
			throw $e;
		}
	} finally { flock($lock, LOCK_UN); fclose($lock); }
	kontrol_id_sync_on_changes();
}
