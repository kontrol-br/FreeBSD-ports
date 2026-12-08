<?php
/* Kontrol-ID network authorization. Transient sessions never enter config.xml
 * or XMLRPC. Only the root controller changes PF; the proxy cannot grant access. */
define('KID_ACCESS_DIR', '/var/db/kontrol-id-access');
define('KID_ACCESS_RUNTIME', '/var/etc/kontrol-id/access-runtime.json');
define('KID_ACCESS_STATE', '/var/etc/kontrol-id/access-state.json');
const KID_ACCESS_DIRECT_LABEL = 'Kontrol-ID portal authorized Internet';
define('KID_ACCESS_SCOPE', '/var/etc/kontrol-id/access-required-sources');
define('KID_ACCESS_CERT', '/var/etc/kontrol-id-access.crt');
define('KID_ACCESS_KEY', '/var/etc/kontrol-id-access.key');

function kontrol_id_portal_account($username, $authcfg) {
	$username = trim((string)$username);
	if (($authcfg['type'] ?? '') !== 'ldap') { return $username; }
	/* Native LDAP routines strip the first component of DOMAIN\\user.
	 * Normalize within this port, leaving the appliance routines untouched. */
	if (strpos($username, '\\') !== false) { $username = substr($username, strrpos($username, '\\')+1); }
	if (!isset($authcfg['ldap_nostrip_at']) && strpos($username, '@') !== false) {
		$username = explode('@', $username, 2)[0];
	}
	/* ldap_get_groups builds its filter directly. Reject filter syntax rather
	 * than passing escaped backslashes through its DOMAIN parsing branch. */
	return strlen($username)>256 || strpbrk($username, "*()\\\0") !== false ? '' : $username;
}

function kontrol_id_portal_mode($settings) {
	$mode = $settings['portal_auth_mode'] ?? 'single';
	if ($mode === 'single' || $mode === '') {
		return ($settings['auth_server'] ?? 'Local Database') === 'Local Database' ? 'local' : 'ad';
	}
	return $mode;
}

/* Choose exactly one provider before checking the password. Even a disabled
 * local account owns its unqualified name. WebGUI external users can have
 * synthetic getUserEntry() results, so consult the actual local user list. */
function kontrol_id_portal_backend($settings, $login, &$username) {
	return kontrol_id_password_backend(kontrol_id_portal_mode($settings), $settings['auth_server'] ?? '', $login, $username);
}

function kontrol_id_password_backend($mode, $server, $login, &$username) {
	$username = $login;
	if ($login === '' || strlen($login) > 256 || preg_match('/[[:cntrl:]]/', $login)) {
		return null;
	}
	if ($mode === 'local' || ($mode === 'local_ad' && strpbrk($login, '@\\') === false)) {
		$matches = array();
		foreach (config_get_path('system/user', array()) as $user) {
			if (isset($user['name']) && strcasecmp($user['name'], $login) === 0) {
				$matches[] = $user['name'];
			}
		}
		if ($matches) {
			$username = $matches[0];
			return count($matches) === 1 ? auth_get_authserver('Local Database') : null;
		}
		if ($mode === 'local') { return auth_get_authserver('Local Database'); }
	}
	if (!in_array($mode, array('ad', 'local_ad'), true)) { return null; }
	$cfg = auth_get_authserver($server);
	if (($cfg['type'] ?? '') !== 'ldap') { return null; }
	if ($mode === 'local_ad') {
		if (strpbrk($login, '@\\') !== false) {
			$parts = preg_split('/[@\\\\]/', $login);
			if (count($parts) !== 2 || in_array('', $parts, true)) { return null; }
			if (str_contains($login, '@')) {
				$cfg['ldap_attr_user'] = 'userPrincipalName';
				$cfg['ldap_nostrip_at'] = true;
			}
		}
	}
	$username = kontrol_id_portal_account($login, $cfg);
	return $username !== '' ? $cfg : null;
}

/* Bind the submitted domain qualifier to the authenticated AD object and
 * use the same account name for policy and logs across AD login formats. */
function kontrol_id_portal_qualified_account($cfg, $login) {
	$dn = $_SESSION['ldapdn'] ?? '';
	if ($dn === '') { return null; }
	try {
		$conn = kontrol_id_directory_connect($cfg);
		try {
			$attr = str_contains($login, '@') ? 'userPrincipalName' : 'msDS-PrincipalName';
			$result = @ldap_read($conn, $dn, '(objectClass=user)', array($attr, 'sAMAccountName'));
			$entry = $result ? (ldap_get_entries($conn, $result)[0] ?? array()) : array();
			$qualified = $entry[strtolower($attr)][0] ?? '';
			return strcasecmp($qualified, $login) === 0 ? ($entry['samaccountname'][0] ?? null) : null;
		} finally { ldap_unbind($conn); }
	} catch (Throwable $e) { return null; }
}

function kontrol_id_portal_ldap_groups($username, $authcfg) {
	$groups = @ldap_get_groups($username, $authcfg);
	$groups = is_array($groups) ? $groups : array();
	$dn = $_SESSION['ldapdn'] ?? '';
	if ($dn === '' || isset($authcfg['ldap_rfc2307'])) { return $groups; }
	/* AD omits the primary group from memberOf. Supplement the native result
	 * using its SID, following MS-ADTS; this runs only at interactive login. */
	$scheme = strpos($authcfg['ldap_urltype'] ?? '', 'SSL') !== false ? 'ldaps' : 'ldap';
	$ldap = ldap_connect($scheme . '://' . ldap_format_host($authcfg['host']) . ':' . (int)$authcfg['ldap_port']);
	if (!$ldap) { return $groups; }
	try {
		ldap_setup_caenv($ldap, $authcfg);
		ldap_set_option($ldap, LDAP_OPT_PROTOCOL_VERSION, 3);
		ldap_set_option($ldap, LDAP_OPT_REFERRALS, 0);
		ldap_set_option($ldap, LDAP_OPT_NETWORK_TIMEOUT, 5);
		ldap_set_option($ldap, LDAP_OPT_TIMELIMIT, 5);
		if (strpos($authcfg['ldap_urltype'] ?? '', 'STARTTLS') !== false && !@ldap_start_tls($ldap)) { return $groups; }
		if (!@ldap_bind($ldap, $authcfg['ldap_binddn'] ?? null, $authcfg['ldap_bindpw'] ?? null)) { return $groups; }
		$q = @ldap_read($ldap, $dn, '(objectClass=*)', array('objectSid','primaryGroupID'));
		if (!$q) { return $groups; }
		$entry = ldap_get_entries($ldap, $q)[0] ?? array();
		$sid = $entry['objectsid'][0] ?? '';
		$rid = $entry['primarygroupid'][0] ?? '';
		if (strlen($sid)<12 || !ctype_digit((string)$rid)) { return $groups; }
		$primary = substr($sid, 0, -4) . pack('V', (int)$rid);
		$q = @ldap_search($ldap, $authcfg['ldap_basedn'],
			'(&(objectClass=group)(objectSid=' . ldap_escape($primary, '', LDAP_ESCAPE_FILTER) . '))', array('cn'),0,1,5);
		if ($q) {
			$entry = ldap_get_entries($ldap, $q)[0] ?? array();
			if (!empty($entry['cn'][0])) { $groups[] = $entry['cn'][0]; }
		}
	} finally { ldap_unbind($ldap); }
	return array_values(array_unique($groups));
}

function kontrol_id_access_enabled($settings = null) {
	$settings = $settings ?? kontrol_id_get_settings();
	return ($settings['enable'] ?? '') === 'on' && ($settings['access_enable'] ?? '') === 'on';
}

function kontrol_id_access_portal_url($settings) {
	$host = trim((string)($settings['access_hostname'] ?? ''));
	if ($host === '' && empty($settings['access_cert_ref'])) { return kontrol_id_portal_url(); }
	if (empty($settings['access_cert_ref']) || !str_contains($host, '.') ||
		!filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) || is_ipaddr($host)) {
		throw new Exception('Select a portal certificate and enter its fully qualified DNS hostname.');
	}
	$gui_host = config_get_path('system/hostname', '') . '.' . config_get_path('system/domain', '');
	if (strcasecmp($host, $gui_host) === 0) {
		throw new Exception('Choose a dedicated DNS name for the access portal.');
	}
	$port = (int)config_get_path('system/webgui/port', 443) ?: 443;
	return 'https://' . strtolower($host) . ($port === 443 ? '' : ':' . $port) . '/kontrol_id_portal.php';
}

function kontrol_id_access_certificate($ref, $host) {
	require_once('certs.inc');
	$cert = lookup_cert($ref)['item'] ?? array();
	$pem = base64_decode($cert['crt'] ?? '', true);
	$key = base64_decode($cert['prv'] ?? '', true);
	$x = $pem ? openssl_x509_parse($pem) : false;
	if (!$x || !$key || !openssl_x509_check_private_key($pem, $key) ||
		time() < $x['validFrom_time_t'] || time() >= $x['validTo_time_t']) {
		throw new Exception('The portal needs a currently valid server certificate with its matching private key.');
	}
	$eku = $x['extensions']['extendedKeyUsage'] ?? '';
	if (str_contains($x['extensions']['basicConstraints'] ?? '', 'CA:TRUE') ||
		($eku !== '' && !str_contains($eku, 'TLS Web Server Authentication') &&
		!str_contains($eku, 'Any Extended Key Usage'))) {
		throw new Exception('Choose a TLS server certificate for the portal.');
	}
	foreach (explode(',', $x['extensions']['subjectAltName'] ?? '') as $san) {
		$san = strtolower(trim($san));
		if ($san === 'dns:' . $host || (str_starts_with($san, 'dns:*.') &&
			substr($host, strpos($host, '.') + 1) === substr($san, 6))) {
			/* Certificate Manager accepts either an embedded PEM chain or a linked CA. */
			if (substr_count($pem, '-----BEGIN CERTIFICATE-----') === 1 && !empty($cert['caref'])) {
				$pem = rtrim($pem) . "\n" . ca_chain($cert);
			}
			return array($pem, $key);
		}
	}
	throw new Exception('The portal DNS name must match a DNS Subject Alternative Name on the selected certificate.');
}

/* Interface selection controls where the portal listens and advertises DHCP.
 * Source selection controls who must sign in. Never copy General into the
 * custom list or turn an empty/invalid selection into an entire subnet. */
function kontrol_id_access_sources(array $settings, array $interfaces) {
	$mode = $settings['access_scope_mode'] ?? 'custom';
	if ($mode === 'general') {
		$scope = kontrol_id_resolve_identity_scope($settings);
		if ($scope['scope'] === 'all') { return array('0.0.0.0/0'); }
		$sources = array_values(array_filter($scope['sources'], fn($source) => !str_contains($source, ':')));
		if (!$sources) {
			throw new Exception('General must include at least one IPv4 source to use the access portal.');
		}
		return $sources;
	}
	if ($mode !== 'custom') { throw new Exception('Select a valid portal source mode.'); }
	$input = trim((string)($settings['access_sources'] ?? ''));
	$scope = kontrol_id_resolve_identity_scope(array('identity_scope' => 'selected',
		'identity_scope_interfaces' => $input === '' ? implode(',', array_keys($interfaces)) : '',
		'identity_scope_sources' => $input));
	return $scope['sources'];
}

function kontrol_id_access_runtime($settings = null) {
	$settings = $settings ?? kontrol_id_get_settings();
	if (!kontrol_id_access_enabled($settings)) {
		return array('enabled' => false, 'interfaces' => array(), 'sources' => array());
	}
	if (!in_array($settings['access_mode'], array('transparent', 'explicit_identity'), true)) {
		throw new Exception('The access portal requires an endpoint identification mode. To use Explicit proxy authentication, disable the Access Portal first or adjust the access mode accordingly.');
	}
	if (config_get_path('system/webgui/protocol', 'http') !== 'https' ||
		!empty($settings['portal_url'])) {
		throw new Exception('Use the local HTTPS portal and leave Portal URL empty before enabling network authorization.');
	}
	require_once('interfaces.inc');
	$interfaces = array();
	foreach (explode(',', kontrol_id_normalize_interfaces($settings['access_interfaces'] ?? '')) as $friendly) {
		if ($friendly === '') { continue; }
		$real = convert_friendly_interface_to_real_interface_name($friendly);
		$ip = get_interface_ip($friendly);
		if ($friendly === 'wan' || !preg_match('/^[a-zA-Z0-9_.]+$/', (string)$real) || !is_ipaddrv4($ip)) {
			throw new Exception('Select configured internal IPv4 interfaces for the access portal.');
		}
		$ipv6 = (string)get_interface_ipv6($friendly);
		if (is_ipaddrv6($ipv6) && stripos($ipv6, 'fe80:') !== 0) {
			throw new Exception('This access portal version requires a VLAN without routed IPv6 or Router Advertisements.');
		}
		foreach (config_get_path('captiveportal', array()) as $zone) {
			if (is_array($zone) && isset($zone['enable']) && in_array($friendly,
				explode(',', $zone['interface'] ?? ''), true)) {
				throw new Exception('Disable the native captive portal on this interface before using the Kontrol-ID portal.');
			}
		}
		$interfaces[$friendly] = array('real' => $real, 'ip' => $ip);
	}
	if (!$interfaces) { throw new Exception('Select at least one internal portal interface.'); }
	$sources = kontrol_id_access_sources($settings, $interfaces);
	foreach ($sources as $source) {
		if (strpos($source, ':') !== false) { throw new Exception('Only IPv4 portal source entries are currently supported.'); }
		foreach ($interfaces as $entry) {
			if (kontrol_id_access_contains($entry['ip'], array($source))) {
				/* The firewall IP must not be a single enrolled endpoint. Whole
				 * LAN subnets are valid and do not capture locally generated traffic. */
				if (strpos($source, '/') === false && strpos($source, '-') === false) {
					throw new Exception('A firewall address cannot be a portal endpoint.');
				}
			}
		}
	}
	$port = (int)($settings['access_http_port'] ?? 8089);
	if ($port < 1024 || $port > 65535 || in_array($port, array(80,443,
		(int)$settings['http_proxy_port'], (int)$settings['https_intercept_port']), true)) {
		throw new Exception('Select a distinct portal HTTP capture port between 1024 and 65535.');
	}
	return array('enabled' => true, 'interfaces' => $interfaces, 'sources' => $sources,
		'separate_capture' => true,
		'port' => $port, 'proxy_port' => (int)$settings['http_proxy_port'],
		'ttl' => 3600 * min(24, kontrol_id_portal_duration_hours($settings['portal_ttl'])),
		'allow_direct' => $settings['access_mode'] === 'transparent',
		'auto_identity' => ($settings['access_auto_identity'] ?? '') === 'on',
		'portal' => kontrol_id_access_portal_url($settings));
}

function kontrol_id_access_contains($ip, array $sources) {
	if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { return false; }
	$n = (int)sprintf('%u', ip2long($ip));
	foreach ($sources as $source) {
		if (strpos($source, '-') !== false) {
			list($first, $last) = explode('-', $source, 2);
			if ($n >= (int)sprintf('%u', ip2long($first)) && $n <= (int)sprintf('%u', ip2long($last))) { return true; }
		} else {
			list($network, $prefix) = array_pad(explode('/', $source, 2), 2, 32);
			$size = 2 ** (32 - (int)$prefix);
			$first = (int)(floor((int)sprintf('%u', ip2long($network)) / $size) * $size);
			if ($n >= $first && $n < $first + $size) { return true; }
		}
	}
	return false;
}

/* Convert scope minus live individual sessions into CIDRs for PF. This avoids
 * using an untrusted reverse-proxy header or generating per-session PF rules. */
function kontrol_id_access_pending(array $sources, array $authorized) {
	$result = array();
	$authorized = array_map(fn($ip) => (int)sprintf('%u', ip2long($ip)), $authorized);
	sort($authorized, SORT_NUMERIC);
	foreach ($sources as $source) {
		if (strpos($source, '-') !== false) {
			list($a, $b) = explode('-', $source, 2);
			$first = (int)sprintf('%u', ip2long($a)); $last = (int)sprintf('%u', ip2long($b));
		} else {
			list($a, $prefix) = array_pad(explode('/', $source, 2), 2, 32);
			$size = 2 ** (32 - (int)$prefix);
			$first = (int)(floor((int)sprintf('%u', ip2long($a)) / $size) * $size);
			$last = (int)($first + $size - 1);
		}
		$segments = array(); $cursor = $first;
		foreach ($authorized as $n) {
			if ($n < $cursor || $n > $last) { continue; }
			if ($n > $cursor) { $segments[] = array($cursor, $n - 1); }
			$cursor = $n + 1;
		}
		if ($cursor <= $last) { $segments[] = array($cursor, $last); }
		foreach ($segments as [$start, $end]) {
			while ($start <= $end) {
				$bits = 0;
				while ($bits < 32 && $start % (2 ** ($bits + 1)) === 0 && $start + (2 ** ($bits + 1)) - 1 <= $end) { ++$bits; }
				$result[] = long2ip($start) . '/' . (32 - $bits);
				$start += 2 ** $bits;
			}
		}
	}
	return array_values(array_unique($result));
}

// Consume the same atomically replaced, validated registry as the proxy.
// These addresses skip login only. They never become network authorizations.
function kontrol_id_access_devices(array $runtime, $path = '/var/etc/kontrol-id/iot-devices.tsv') {
	$devices = array();
	$locals = array_column($runtime['interfaces'] ?? array(), 'ip');
	foreach (@file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: array() as $line) {
		$fields = explode("\t", $line);
		if (count($fields) !== 4) { continue; }
		[$ip, $local, $name, $group] = $fields;
		if ($name !== '' && $group !== '' && in_array($local, $locals, true) &&
		    kontrol_id_access_contains($ip, $runtime['sources'])) {
			$devices[$ip] = $local;
		}
	}
	return $devices;
}

function kontrol_id_access_db() {
	if (!is_dir(KID_ACCESS_DIR)) { mkdir(KID_ACCESS_DIR, 0700, true); }
	chmod(KID_ACCESS_DIR, 0700); chown(KID_ACCESS_DIR, 'root');
	$db = new SQLite3(KID_ACCESS_DIR . '/sessions.db');
	chmod(KID_ACCESS_DIR . '/sessions.db', 0600);
	$db->busyTimeout(2000);
	$db->exec('CREATE TABLE IF NOT EXISTS sessions (ip TEXT PRIMARY KEY, username TEXT NOT NULL,
		backend TEXT NOT NULL, source TEXT NOT NULL, mac TEXT NOT NULL DEFAULT \'\',
		created INTEGER NOT NULL, expires INTEGER NOT NULL, token TEXT NOT NULL)');
	$db->exec('CREATE TABLE IF NOT EXISTS revocations (ip TEXT PRIMARY KEY, expires INTEGER NOT NULL)');
	return $db;
}

function kontrol_id_access_neighbors() {
	$lines = array(); exec('/usr/sbin/arp -an', $lines);
	$neighbors = array();
	foreach ($lines as $line) {
		if (preg_match('/\(([0-9.]+)\) at ([0-9a-f:]{17}) on ([a-zA-Z0-9_.]+)/i', $line, $match)) {
			$neighbors[$match[1]] = array('mac' => strtolower($match[2]), 'interface' => $match[3]);
		}
	}
	return $neighbors;
}

function kontrol_id_access_grant($ip, $username, $backend) {
	$runtime = kontrol_id_access_runtime();
	if (!kontrol_id_access_contains($ip, $runtime['sources']) || isset(kontrol_id_access_devices($runtime)[$ip])) {
		throw new Exception('This source is outside the access portal scope.');
	}
	$neighbors = kontrol_id_access_neighbors();
	$token = bin2hex(random_bytes(24));
	$db = kontrol_id_access_db();
	$stmt = $db->prepare('INSERT INTO sessions VALUES(:ip,:username,:backend,\'portal\',:mac,:created,:expires,:token)
		ON CONFLICT(ip) DO UPDATE SET username=excluded.username,backend=excluded.backend,source=excluded.source,
		mac=excluded.mac,created=excluded.created,expires=excluded.expires,token=excluded.token');
	foreach (array('ip'=>$ip,'username'=>$username,'backend'=>$backend,'mac'=>$neighbors[$ip]['mac'] ?? '',
		'created'=>time(),'expires'=>time()+$runtime['ttl'],'token'=>hash('sha256',$token)) as $key=>$value) {
		$stmt->bindValue(':' . $key, $value, is_int($value) ? SQLITE3_INTEGER : SQLITE3_TEXT);
	}
	if (!$stmt->execute()) { throw new Exception('Unable to authorize this station.'); }
	$stmt = $db->prepare('DELETE FROM revocations WHERE ip=:ip');
	$stmt->bindValue(':ip', $ip, SQLITE3_TEXT); $stmt->execute();
	$db->close();
	return $token;
}

function kontrol_id_access_status($ip) {
	$runtime = json_decode((string)@file_get_contents(KID_ACCESS_RUNTIME), true);
	$required = !empty($runtime['enabled']) && kontrol_id_access_contains($ip, $runtime['sources'] ?? array());
	$state = json_decode((string)@file_get_contents(KID_ACCESS_STATE), true);
	if (($state['updated'] ?? 0) >= time()-5 && isset($state['devices'][$ip])) {
		$required = false;
	}
	$session = ($state['updated'] ?? 0) >= time()-5 ? ($state['sessions'][$ip] ?? null) : null;
	return array('required'=>$required, 'authorized'=>is_array($session) && ($session['expires'] ?? 0)>time(),
		'session'=>$session, 'portal'=>$runtime['portal'] ?? kontrol_id_portal_url());
}

/* A network login is authoritative in sessions.db. The helper's
 * kontrol-access: row is a three-second mirror refreshed by the controller. */
function kontrol_id_access_revoke($ip, $manual = true, $expected = null) {
	if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { return false; }
	$db = kontrol_id_access_db();
	$db->enableExceptions(true);
	try {
		$db->exec('BEGIN IMMEDIATE');
		if ($expected !== null) {
			$stmt = $db->prepare('SELECT token FROM sessions WHERE ip=:ip AND expires>:now');
			$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
			$stmt->bindValue(':now', time(), SQLITE3_INTEGER);
			$row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
			if (!$row || !hash_equals(hash('sha256', $row['token']), $expected)) {
				$db->exec('ROLLBACK');
				return false;
			}
		}
		$stmt = $db->prepare('DELETE FROM sessions WHERE ip=:ip');
		$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
		$stmt->execute();
		if ($manual) {
			$stmt = $db->prepare('INSERT INTO revocations VALUES(:ip,:expires) ON CONFLICT(ip) DO UPDATE SET expires=excluded.expires');
			$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
			$stmt->bindValue(':expires', time()+86400, SQLITE3_INTEGER);
			$stmt->execute();
		}
		$db->exec('COMMIT');
	} finally {
		$db->close(); // SQLite rolls back any uncommitted changes on close.
	}
	if ($manual) { syslog(LOG_INFO, '[Kontrol-ID portal] Revoked network session for ' . $ip); }
	return true;
}

/* Only the controller writes PF and removes cached network identities.
 * Wait for its acknowledgement on administrative requests, never on the data path. */
function kontrol_id_access_confirm_revocation($ip) {
	$deadline = microtime(true) + 3;
	do {
		$state = json_decode((string)@file_get_contents(KID_ACCESS_STATE), true);
		if (($state['updated'] ?? 0) >= time()-5 && is_array($state['sessions'] ?? null) &&
			!isset($state['sessions'][$ip])) {
			return true;
		}
		usleep(100000);
	} while (microtime(true) < $deadline);
	return false;
}

function kontrol_id_portal_revoke_session(SQLite3 $db, $ip, $version) {
	if (!filter_var($ip, FILTER_VALIDATE_IP) || !is_string($version)) { return false; }
	$db->busyTimeout(2000);
	$db->enableExceptions(true);
	$stmt = $db->prepare('SELECT username,backend,created_at,expires_at FROM portal_sessions
		WHERE ip=:ip AND revoked=0 AND expires_at>:now');
	$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
	$stmt->bindValue(':now', time(), SQLITE3_INTEGER);
	$row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
	if (!$row) { return false; }
	if (str_starts_with($row['backend'], 'kontrol-access:')) {
		if (!kontrol_id_access_revoke($ip, true, $version)) { return false; }
		if (!kontrol_id_access_confirm_revocation($ip)) {
			throw new RuntimeException('The access controller has not confirmed revocation. Refresh the session list.');
		}
		return true;
	}
	if (!hash_equals(kontrol_id_proxy_session_version($row), $version)) { return false; }
	$stmt = $db->prepare('UPDATE portal_sessions SET revoked=1 WHERE ip=:ip AND revoked=0
		AND username=:username AND backend=:backend AND created_at=:created_at AND expires_at=:expires_at');
	$stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
	foreach ($row as $name=>$value) {
		$stmt->bindValue(':' . $name, $value, is_int($value) ? SQLITE3_INTEGER : SQLITE3_TEXT);
	}
	$stmt->execute();
	return $db->changes() === 1;
}

function kontrol_id_proxy_session_version($row) {
	return hash('sha256', serialize([$row['username'], $row['backend'], $row['created_at'], $row['expires_at']]));
}

function kontrol_id_access_nginx($params) {
	if (($params['section'] ?? '') !== 'server') { return ''; }
	$r = kontrol_id_access_runtime();
	if (empty($r['enabled'])) { return ''; }
	$listen = '';
	foreach ($r['interfaces'] as $entry) { $listen .= "\t\tlisten {$entry['ip']}:{$r['port']};\n"; }
	$capture = "\tserver {\n{$listen}\t\tserver_name _;\n\t\taccess_log off;\n" .
		"\t\tadd_header Cache-Control \"no-store\" always;\n" .
		"\t\tlocation / { return 302 {$r['portal']}?network=1; }\n\t}\n";
	$settings = kontrol_id_get_settings();
	if (empty($settings['access_cert_ref'])) { return $capture; }
	$host = parse_url($r['portal'], PHP_URL_HOST);
	try {
		[$pem, $key] = kontrol_id_access_certificate($settings['access_cert_ref'], $host);
		kontrol_id_atomic_write(KID_ACCESS_CERT, $pem, 0600, 'wheel');
		kontrol_id_atomic_write(KID_ACCESS_KEY, $key, 0600, 'wheel');
	} catch (Exception $e) {
		syslog(LOG_ERR, '[Kontrol-ID] Portal TLS: ' . $e->getMessage());
		return $capture;
	}
	/* Share the existing IPv4 WebGUI socket by SNI. A more specific listen
	 * address would steal the WebGUI default for every hostname on that IP. */
	$port = parse_url($r['portal'], PHP_URL_PORT) ?: 443;
	$addresses = array_map(fn($entry) => preg_quote($entry['ip'], '/'), $r['interfaces']);
	$local = implode('|', $addresses);
	$tls = "\tserver {\n\t\tlisten {$port} ssl;\n\t\tserver_name {$host};\n" .
		"\t\tssl_certificate " . KID_ACCESS_CERT . ";\n\t\tssl_certificate_key " . KID_ACCESS_KEY . ";\n" .
		"\t\tif (\$server_addr !~ ^({$local})$) { return 404; }\n" .
		"\t\troot /usr/local/www;\n\t\tclient_max_body_size 16k;\n" .
		"\t\tlocation = / { return 302 /kontrol_id_portal.php?network=1; }\n";
	foreach (array('kontrol_id_portal.php', 'kontrol_id_capport.php') as $script) {
		$tls .= "\t\tlocation = /{$script} {\n\t\t\tfastcgi_pass unix:/var/run/php-fpm.socket;\n" .
			"\t\t\tfastcgi_param SCRIPT_FILENAME /usr/local/www/{$script};\n" .
			"\t\t\tfastcgi_param HTTP_PROXY \"\";\n\t\t\tinclude /usr/local/etc/nginx/fastcgi_params;\n\t\t}\n";
	}
	return $capture . $tls . "\t\tlocation / { return 404; }\n\t}\n";
}

function kontrol_id_access_rules($type, $settings = null) {
	$settings = $settings ?? kontrol_id_get_settings();
	$r = kontrol_id_access_runtime($settings);
	if (empty($r['enabled'])) { return ''; }
	$rules = '';
	if ($type === 'pfearly') {
		$initial = implode(', ', kontrol_id_access_pending($r['sources'], array()));
		$rules .= "table <KID_ACCESS_PENDING> persist { {$initial} }\n" .
			"table <KID_ACCESS_CAPTURE> persist { {$initial} }\n" .
			"table <KID_ACCESS_AUTH> persist\n";
		$webport = (int)config_get_path('system/webgui/port', 443) ?: 443;
		foreach ($r['interfaces'] as $entry) {
			$if = $entry['real'];
			$mobile = kontrol_id_mobile_enabled($settings) && get_interface_ip($settings['mobile_interface']) === $entry['ip']
				? ',' . (int)$settings['mobile_port'] : '';
			// Each quick decision must match a pending client on this interface.
			// Other traffic continues through the administrator's ordinary rules.
			$from = "in quick on {$if} inet";
			$pending = 'from <KID_ACCESS_PENDING>';
			$rules .= "pass {$from} proto udp {$pending} port 68 to { 255.255.255.255, ({$if}) } port 67\n" .
				"pass {$from} proto {tcp,udp} {$pending} to ({$if}) port 53\n" .
				"pass {$from} proto tcp {$pending} to ({$if}) port {80,{$webport},{$r['port']},{$r['proxy_port']}{$mobile}}\n" .
				"block return in log quick on {$if} inet {$pending} to any label \"Kontrol-ID portal: login required\"\n";
			/* No routed IPv6 is accepted by the form. Prevent a later generic
			 * IPv6 allow rule from silently bypassing this IPv4-only portal. */
			$rules .= "block return in log quick on {$if} inet6 all label \"Kontrol-ID portal IPv4 only\"\n";
		}
	} elseif ($type === 'nat') {
		foreach ($r['interfaces'] as $entry) {
			$rules .= "rdr pass on {$entry['real']} inet proto tcp from <KID_ACCESS_CAPTURE> to !({$entry['real']}) port 80 -> {$entry['ip']} port {$r['port']}\n";
		}
	} elseif (($type === 'filter' || $type === 'rule') && $r['allow_direct']) {
		// PF accepts a positive address list. Exclude RFC1918, loopback,
		// link-local and multicast/reserved space from the Internet pass.
		$destinations = implode(', ', kontrol_id_access_pending(array(
			'0.0.0.0-9.255.255.255', '11.0.0.0-126.255.255.255',
			'128.0.0.0-169.253.255.255', '169.255.0.0-172.15.255.255',
			'172.32.0.0-192.167.255.255', '192.169.0.0-223.255.255.255'), array()));
		foreach ($r['interfaces'] as $entry) {
			/* User quick blocks retain precedence. Never grant private-network
			 * lateral access; such access still requires the administrator rules. */
			$rules .= "pass in quick on {$entry['real']} inet from <KID_ACCESS_AUTH> to { {$destinations} } keep state label \"" . KID_ACCESS_DIRECT_LABEL . "\"\n";
		}
	}
	return $rules;
}

function kontrol_id_access_configure() {
	$r = kontrol_id_access_runtime();
	$previous = json_decode((string)@file_get_contents(KID_ACCESS_RUNTIME), true);
	$settings = kontrol_id_get_settings();
	if (empty($r['enabled']) || empty($settings['access_cert_ref'])) {
		@unlink(KID_ACCESS_KEY); @unlink(KID_ACCESS_CERT);
	}
	kontrol_id_access_dhcp($settings);
	kontrol_id_set_settings($settings);
	kontrol_id_atomic_write(KID_ACCESS_RUNTIME, json_encode($r), 0640, 'proxy');
	kontrol_id_atomic_write(KID_ACCESS_SCOPE, "scope=selected\n" . implode("\n", $r['sources']) . "\n", 0640, 'proxy');
	if (!empty($r['enabled'])) {
		kontrol_id_access_db()->close();
		// Replace controllers that do not maintain a separate HTTP capture table.
		$upgrade = !empty($previous['enabled']) && empty($previous['separate_capture'])
			&& is_file('/var/run/kontrol-id-access.supervisor.pid');
		mwexec('/usr/local/etc/rc.d/kontrol_id_access ' . ($upgrade ? 'onerestart' : 'onestart'));
	} else {
		if (is_file('/var/run/kontrol-id-access.supervisor.pid')) { mwexec('/usr/local/etc/rc.d/kontrol_id_access onestop'); }
		@unlink(KID_ACCESS_STATE);
	}
	install_cron_job('/usr/local/bin/php -q /usr/local/libexec/kontrol-id-access.php --watchdog',
		!empty($r['enabled']), '*', '*', '*', '*', '*', 'root', false);
}

function kontrol_id_access_dhcp(&$settings) {
	$owned = kontrol_id_wpad_decode_state($settings['access_dhcp_ownership'] ?? '');
	$desired = array();
	if (kontrol_id_access_enabled($settings) && ($settings['access_manage_dhcp'] ?? '') === 'on') {
		$r = kontrol_id_access_runtime($settings);
		$url = preg_replace('#/kontrol_id_portal\.php$#', '/kontrol_id_capport.php', $r['portal']);
		foreach ($r['interfaces'] as $name=>$entry) {
			if (!config_path_enabled('dhcpd/' . $name, 'enable')) {
				throw new Exception('DHCP must be enabled on ' . $name . ' to manage Option 114.');
			}
			$desired[$name] = $url;
		}
	}
	$next = array();
	foreach (array_unique(array_merge(array_keys($owned), array_keys($desired))) as $name) {
		if (!preg_match('/^[a-zA-Z0-9_.]+$/D', $name)) { throw new Exception('Invalid DHCP ownership interface.'); }
		$kea = config_get_path('dhcpbackend') === 'kea';
		$path = 'dhcpd/' . $name . ($kea ? '/custom_kea_config' : '/numberoptions/item');
		$custom = array();
		if ($kea) {
			$encoded = (string)config_get_path($path, '');
			if ($encoded !== '') {
				$custom = json_decode((string)base64_decode($encoded, true), true);
				if (!is_array($custom)) { throw new Exception('Invalid custom Kea JSON on ' . $name); }
			}
			$options = $custom['option-data'] ?? array();
		} else { $options = config_get_path($path, array()); }
		$matches = array();
		foreach ($options as $i=>$option) {
			if ((string)($option[$kea?'code':'number'] ?? '') === '114' ||
				($kea && ($option['name'] ?? '') === 'v4-captive-portal')) { $matches[$i] = $option; }
		}
		if (count($matches)>1) { throw new Exception('Duplicate DHCP Option 114 on ' . $name); }
		$previous = $owned[$name] ?? null;
		$current = $matches ? reset($matches) : null;
		if ($current !== null && $current === $previous) {
			unset($options[array_key_first($matches)]); $current = null;
		}
		if (isset($desired[$name])) {
			if ($current !== null) { throw new Exception('An unmanaged DHCP Option 114 already exists on ' . $name . '. It was not overwritten.'); }
			$option = $kea ? array('code'=>114, 'space'=>'dhcp4', 'csv-format'=>false,
				'always-send'=>true, 'data'=>bin2hex($desired[$name])) :
				array('number'=>'114','type'=>'text','value'=>base64_encode($desired[$name]));
			$options[] = $option; $next[$name] = $option;
		}
		$options = array_values($options);
		if ($kea) {
			if ($options) { $custom['option-data'] = $options; } else { unset($custom['option-data']); }
			config_set_path($path, $custom ? base64_encode(json_encode($custom, JSON_UNESCAPED_SLASHES)) : '');
		} else { config_set_path($path, $options); }
	}
	$settings['access_dhcp_ownership'] = kontrol_id_wpad_encode_state($next);
}

function kontrol_id_remove_mobile_mtls() {
	$changed = false;
	foreach (array('/usr/local/www/kontrol_id_mtls.php', '/usr/local/pkg/kontrol_id_mtls.inc') as $retired) {
		if (is_file($retired) || is_link($retired)) { unlink($retired); }
	}
	$settings = config_get_path('installedpackages/kontrolid/config/0', array());
	foreach (array('mtls_enable','mtls_port','mtls_ca_ref','mtls_cert_ref','mtls_require_cert',
		'mtls_server_cert_ref','mtls_require_certificate') as $key) {
		if (array_key_exists($key, $settings)) { unset($settings[$key]); $changed = true; }
	}
	if ($changed) { config_set_path('installedpackages/kontrolid/config/0', $settings); }
	if (config_get_path('installedpackages/kontrolidmtls') !== null) {
		config_del_path('installedpackages/kontrolidmtls'); $changed = true;
	}
	/* Only this retired feature's fixed paths. The shared CA, WinRM keys,
	 * portal certificate and unrelated appliance certificates remain intact. */
	foreach (array('/var/etc/kontrol-id/mtls', '/var/etc/kontrol-id/mtls-devices',
		'/var/etc/kontrol-id/mtls-pac-dev') as $path) {
		if (is_link($path)) { unlink($path); continue; }
		if (is_dir($path) && realpath($path) === $path) {
			$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path,
				FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
			foreach ($it as $entry) {
				if ($entry->isLink() || $entry->isFile()) { unlink($entry->getPathname()); }
				elseif ($entry->isDir()) { rmdir($entry->getPathname()); }
			}
			rmdir($path);
		} elseif (is_file($path)) { unlink($path); }
	}
	return $changed;
}
