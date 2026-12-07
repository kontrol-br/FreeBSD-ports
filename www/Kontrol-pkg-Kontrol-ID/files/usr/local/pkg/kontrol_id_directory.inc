<?php
/* Legacy configurations store comma-separated CNs. Directory selections are
 * bound to the selected server and AD security group SIDs, including on rename. */
const KID_AD_PREFIX = 'ADSID1:';

function kontrol_id_directory_selection($value, $server) {
	if (!is_string($value) || strlen($value) > 65536) {
		throw new InvalidArgumentException('Invalid group selection.');
	}
	if (!str_starts_with($value, KID_AD_PREFIX)) { return null; }
	$data = json_decode((string)base64_decode(substr($value, strlen(KID_AD_PREFIX)), true), true);
	if (($data['server'] ?? null) !== $server ||
		!is_array($data['groups'] ?? null) || !array_is_list($data['groups']) ||
		!count($data['groups']) || count($data['groups']) > 128) {
		throw new InvalidArgumentException('Select one or more groups from the current LDAP server.');
	}
	$groups = [];
	foreach ($data['groups'] as $group) {
		$sid = $group['sid'] ?? '';
		$name = $group['name'] ?? '';
		if (!is_string($sid) || !preg_match('/^01[0-9a-f]{15,135}$/D', $sid) ||
			strlen($sid) !== 16 + 8 * hexdec(substr($sid, 2, 2)) ||
			!is_string($name) || trim($name) === '' || strlen($name) > 512) {
			throw new InvalidArgumentException('Invalid Active Directory group. Select the group again.');
		}
		$groups[$sid] = $name;
	}
	return $groups;
}

function kontrol_id_directory_summary($value, $server) {
	try { $groups = kontrol_id_directory_selection($value, $server); }
	catch (InvalidArgumentException $e) { return 'Reselect groups for this server'; }
	return $groups === null ? $value : implode(', ', $groups);
}

function kontrol_id_directory_connect($cfg) {
	$transport = $cfg['ldap_urltype'] ?? '';
	$ssl = str_contains($transport, 'SSL');
	$conn = ldap_connect(($ssl ? 'ldaps://' : 'ldap://') . ldap_format_host($cfg['host']) .
		':' . (int)($cfg['ldap_port'] ?? ($ssl ? 636 : 389)));
	if (!$conn) { throw new RuntimeException('Unable to connect to the selected LDAP server.'); }
	try {
		ldap_setup_caenv($conn, $cfg);
		ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
		ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);
		ldap_set_option($conn, LDAP_OPT_NETWORK_TIMEOUT, 5);
		ldap_set_option($conn, LDAP_OPT_TIMELIMIT, 5);
		if (str_contains($transport, 'STARTTLS') && !@ldap_start_tls($conn)) {
			throw new RuntimeException('StartTLS failed on the selected LDAP server.');
		}
		if (!@ldap_bind($conn, $cfg['ldap_binddn'] ?? null, $cfg['ldap_bindpw'] ?? null)) {
			throw new RuntimeException('LDAP bind failed. Verify the server, transport and bind account.');
		}
		return $conn;
	} catch (Throwable $error) {
		ldap_unbind($conn);
		throw $error;
	}
}

/* Only test the authenticated account's directory-issued group SIDs. Display
 * labels are never used to grant access, even for identically named groups. */
function kontrol_id_directory_authorized($username, $cfg, $value, $portal = true) {
	try {
		$selected = kontrol_id_directory_selection($value, $cfg['name']);
		if ($selected === null) {
			$groups = $portal ? kontrol_id_portal_ldap_groups($username, $cfg) : @ldap_get_groups($username, $cfg);
			$wanted = array_filter(array_map('trim', explode(',', $value)), 'strlen');
			return (bool)array_intersect(array_map('strtolower', $wanted), array_map('strtolower', (array)$groups));
		}
		$dn = $_SESSION['ldapdn'] ?? '';
		if ($dn === '') { return false; }
		$conn = kontrol_id_directory_connect($cfg);
		try {
			$result = @ldap_read($conn, $dn, '(objectClass=user)', ['tokenGroups']);
			if (!$result || !($entry = ldap_first_entry($conn, $result))) { return false; }
			$sids = @ldap_get_values_len($conn, $entry, 'tokenGroups');
			for ($i = 0; $i < ($sids['count'] ?? 0); ++$i) {
				if (isset($selected[bin2hex($sids[$i])])) { return true; }
			}
			return false;
		} finally { ldap_unbind($conn); }
	} catch (Throwable $e) { return false; }
}

function kontrol_id_directory_page($cfg, $parent, $query, $cursor) {
	$base = trim($cfg['ldap_basedn'] ?? '');
	if ($base === '') { throw new RuntimeException('Configure a Base DN on the selected LDAP server.'); }
	$parent = $parent === '' ? $base : $parent;
	$base_parts = @ldap_explode_dn($base, 0);
	$parts = @ldap_explode_dn($parent, 0);
	if (!$parts || !$base_parts) { throw new InvalidArgumentException('Invalid directory path.'); }
	unset($parts['count'], $base_parts['count']);
	if (array_map('strtolower', array_slice($parts, -count($base_parts))) !== array_map('strtolower', $base_parts)) {
		throw new InvalidArgumentException('Directory path is outside the configured Base DN.');
	}
	$cookie = base64_decode($cursor, true);
	if ($cookie === false || strlen($cookie) > 2048 || strlen($query) > 128) {
		throw new InvalidArgumentException('Invalid LDAP search.');
	}
	$security_group = '(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648))';
	if ($query !== '') {
		$name = ldap_escape($query, '', LDAP_ESCAPE_FILTER);
		$filter = "(&{$security_group}(|(cn=*{$name}*)(sAMAccountName=*{$name}*)))";
	} else {
		$filter = "(|(objectClass=organizationalUnit)(objectCategory=container)(objectClass=builtinDomain){$security_group})";
	}
	$conn = kontrol_id_directory_connect($cfg);
	try {
		$search = $query === '' ? 'ldap_list' : 'ldap_search';
		$result = @$search($conn, $parent, $filter, ['name','objectSid','objectClass'], 0, 0, 5, LDAP_DEREF_NEVER,
			[['oid'=>LDAP_CONTROL_PAGEDRESULTS, 'iscritical'=>true, 'value'=>['size'=>100,'cookie'=>$cookie]]]);
		if (!$result || !ldap_parse_result($conn, $result, $code, $matched, $message, $refs, $controls) || $code !== 0) {
			throw new RuntimeException('Cannot list this directory. Verify the Base DN and directory read permissions.');
		}
		$rows = [];
		for ($entry = ldap_first_entry($conn, $result); $entry; $entry = ldap_next_entry($conn, $entry)) {
			$attrs = ldap_get_attributes($conn, $entry);
			$name = $attrs['name'][0] ?? '';
			$classes = array_map('strtolower', $attrs['objectClass'] ?? []);
			if ($name === '') { continue; }
			$row = ['name'=>$name, 'dn'=>ldap_get_dn($conn, $entry)];
			if (in_array('group', $classes, true)) {
				if (empty($attrs['objectSid'][0])) { continue; }
				$row['sid'] = bin2hex($attrs['objectSid'][0]);
			}
			$rows[] = $row;
		}
		usort($rows, static fn($a,$b) => (isset($a['sid']) <=> isset($b['sid'])) ?: strnatcasecmp($a['name'],$b['name']));
		return ['base'=>$base, 'rows'=>$rows, 'cursor'=>base64_encode($controls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '')];
	} finally { ldap_unbind($conn); }
}
