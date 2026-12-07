<?php
require_once __DIR__ . '/../files/usr/local/pkg/kontrol_id_table.inc';
function check_table($ok) {
	if (!$ok) { throw new RuntimeException('Sort test failed at line ' . debug_backtrace()[0]['line']); }
}
$columns = ['ip'=>'IP','username'=>'User','expires'=>'Expires'];
$db = new SQLite3(':memory:');
$db->enableExceptions(true);
$db->exec('CREATE TABLE endpoints (ip TEXT,hostname TEXT,cert_sha256 TEXT,enrolled_at INTEGER)');
$rows = [];
for ($i=101; $i>0; --$i) {
	$ip = '192.0.2.' . $i;
	$rows[$ip] = ['ip'=>$ip,'username'=>$i===1?'Zelda':'alice','expires'=>200-$i];
	$db->exec("INSERT INTO endpoints VALUES ('$ip','host$i','$i',$i)");
}
foreach (['asc'=>1,'desc'=>101] as $dir=>$first) {
	$t = new KontrolIdTable($columns, ['sort'=>'ip','dir'=>$dir], ['q'=>'a&b'], 'username');
	$t->sortRows($rows);
	check_table(reset($rows)['ip'] === '192.0.2.' . $first);
	check_table(array_values(array_slice($rows,50,1))[0]['ip'] === '192.0.2.51');
	check_table($db->querySingle('SELECT ip FROM endpoints ORDER BY ' . $t->stationOrder($db) . ' LIMIT 1 OFFSET 50') === '192.0.2.51');
	check_table(str_contains($t->pageUrl(2), "q=a%26b&amp;sort=ip&amp;dir={$dir}&amp;page=2"));
	check_table(substr_count($t->headers(), 'aria-sort=') === 1);
}
$t = new KontrolIdTable($columns, ['sort'=>'expires'], [], 'ip');
$t->sortRows($rows);
check_table(reset($rows)['expires'] === 199);
$t = new KontrolIdTable($columns, ['sort'=>'username'], [], 'ip');
$t->sortRows($rows);
check_table(end($rows)['username'] === 'Zelda');
$rows = [];
$t->sortRows($rows);
check_table($rows === []);
$t = new KontrolIdTable(['enrolled_at'=>'Enrolled'], ['sort'=>'invalid','dir'=>'invalid'], [], 'enrolled_at');
check_table($db->querySingle('SELECT enrolled_at FROM endpoints ORDER BY ' . $t->stationOrder($db)) === 101);
echo "Portal sorting tests passed\n";
