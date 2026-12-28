<?php
/*
 * Shared readers for the Suricata GUI and dashboard widget.
 * SPDX-License-Identifier: Apache-2.0
 */

// A partial log line can yield false, a normalized date or a ValueError.
function suricata_log_timestamp($value, string $format): ?DateTime {
	if (!is_string($value) || $value === '' || str_contains($value, "\0")) {
		return null;
	}
	$date = date_create_from_format($format, $value);
	if ($date === false || (date_get_last_errors()['warning_count'] ?? 0) > 0) {
		return null;
	}
	return $date;
}

// Fast alerts, decoder events and PF blocks have the same rule header.
function suricata_log_header(string $line): ?array {
	$end = strpos($line, ' ');
	if ($end === false || str_contains($line, "\0")) {
		return null;
	}
	$time = suricata_log_timestamp(substr($line, 0, $end), 'm/d/Y-H:i:s.u');
	if ($time === null || !preg_match('/\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*)\[\*\*\]\s+(?:\[Classification:\s*(.*?)\]\s+)?\[Priority:\s*(\d+)\]/', $line, $parts)) {
		return null;
	}

	return [
		'time' => $time,
		'gid' => $parts[1],
		'sid' => $parts[2],
		'rev' => $parts[3],
		'msg' => trim($parts[4]),
		'class' => trim($parts[5] ?? '') ?: '(null)',
		'priority' => $parts[6],
	];
}

// The filename prefilter also matches unrelated EVE events and partial JSON.
function suricata_log_fileinfo(string $line): ?array {
	$fields = json_decode($line, true);
	if (!is_array($fields) || !is_string($fields['fileinfo']['filename'] ?? null) ||
	    !is_numeric($fields['fileinfo']['size'] ?? null) ||
	    !is_string($fields['proto'] ?? null) ||
	    !filter_var($fields['src_ip'] ?? null, FILTER_VALIDATE_IP) ||
	    !filter_var($fields['dest_ip'] ?? null, FILTER_VALIDATE_IP)) {
		return null;
	}
	$fields['timestamp'] = suricata_log_timestamp($fields['timestamp'] ?? null, 'Y-m-d\TH:i:s.uP');
	if ($fields['timestamp'] === null) {
		return null;
	}
	$fields['app_proto'] = is_string($fields['app_proto'] ?? null) ? $fields['app_proto'] : 'n/a';
	$fields['src_port'] ??= '';
	$fields['dest_port'] ??= '';
	return $fields;
}
