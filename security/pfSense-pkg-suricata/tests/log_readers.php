<?php
// SPDX-License-Identifier: Apache-2.0
// Run with php tests/log_readers.php from the port directory.
if (PHP_SAPI !== 'cli') {
	exit(1);
}
require_once __DIR__ . '/../files/usr/local/pkg/suricata/suricata_log.inc';
set_error_handler(function ($level, $message) {
	throw new RuntimeException($message);
});

function check_log_case(bool $ok, string $case): void {
	if (!$ok) {
		throw new RuntimeException($case);
	}
}

$time = '12/23/2026-15:59:44.123456';
$event = '  [Drop] [**] [1:123:2] Sample [**] [Classification: Test] [Priority: 1] {TCP} 192.0.2.1:80';
$count = 0;
foreach ([$time . $event, 'partial', 'invalid' . $event, "time\0" . $event,
    '02/30/2026-15:59:44.1' . $event, $time . '  [**] [1:2:', $time . $event] as $line) {
	$fields = suricata_log_header($line);
	if ($fields === null) {
		continue;
	}
	check_log_case($fields['time']->format('H:i:s.u') === '15:59:44.123456', 'alert time');
	check_log_case($fields['sid'] === '123' && $fields['msg'] === 'Sample', 'alert identity');
	check_log_case($fields['class'] === 'Test' && $fields['priority'] === '1', 'alert class');
	$count++;
}
check_log_case($count === 2, 'valid events before and after damaged lines');
$decoder = $time . '  [**] [1:125:3] Decoder [**] [Priority: 2] [**] [Raw pkt: xyz]';
check_log_case(suricata_log_header($decoder)['class'] === '(null)', 'decoder event');

$file = [
	'timestamp' => '2026-12-23T13:34:22.123456-0300',
	'src_ip' => '2001:db8::1',
	'dest_ip' => '192.0.2.1',
	'proto' => 'TCP',
	'fileinfo' => ['size' => 345, 'filename' => 'example.txt'],
];
foreach (['{', 'null', '{"event_type":"http","filename":"example.txt"}',
    json_encode(['timestamp' => "bad\0date"] + $file), json_encode(['timestamp' => 42] + $file)] as $line) {
	check_log_case(suricata_log_fileinfo($line) === null, 'invalid EVE entry');
}
$fields = suricata_log_fileinfo(json_encode($file));
check_log_case($fields['timestamp']->format('H:i:s') === '13:34:22', 'EVE timestamp');
check_log_case($fields['app_proto'] === 'n/a' && $fields['dest_port'] === '', 'optional EVE fields');
echo "Suricata log readers OK\n";
