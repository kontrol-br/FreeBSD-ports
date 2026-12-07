<?php
// Run on a Kontrol test appliance. Config/alias changes stay in this process.
require_once($argv[1] ?? '/usr/local/pkg/kontrol_id.inc');

function scope_expect($condition, $name) {
    if (!$condition) {
        throw new Exception($name);
    }
    echo "PASS {$name}\n";
}

scope_expect(kontrol_id_defaults()['identity_scope'] === 'all', 'backward-compatible default');
foreach (array(
    '192.168.101.77/24' => '192.168.101.0/24',
    '192.168.101.10-192.168.101.20' => '192.168.101.10-192.168.101.20',
    '2001:db8:101::9/64' => '2001:db8:101::/64'
) as $input => $expected) {
    scope_expect(kontrol_id_identity_scope_entry($input) === $expected, $input);
}

$settings = kontrol_id_get_settings();
$settings['identity_scope'] = 'selected';
$settings['identity_scope_interfaces'] = '';
$settings['identity_scope_sources'] = "192.168.101.0/24\n192.168.102.20-192.168.102.80,2001:db8:103::/64";
$errors = array();
kontrol_id_validate($settings, $errors);
scope_expect($settings['identity_scope_sources'] ===
    '192.168.101.0/24;192.168.102.20-192.168.102.80;2001:db8:103::/64', 'persistent textarea delimiters');
scope_expect(!array_filter($errors, function($error) {
    return stripos($error, 'identification') !== false;
}), 'valid scope accepted by native form');

$original_aliases = config_get_path('aliases/alias', array());
try {
    $aliases = $original_aliases;
    $aliases[] = array('name' => 'KID_SCOPE_UNIT_CHILD', 'type' => 'network',
        'address' => '192.168.101.0/24 192.168.103.0/24');
    $aliases[] = array('name' => 'KID_SCOPE_UNIT_PARENT', 'type' => 'network',
        'address' => 'KID_SCOPE_UNIT_CHILD 192.168.104.0/24');
    config_set_path('aliases/alias', $aliases);
    $settings['identity_scope_sources'] = 'KID_SCOPE_UNIT_PARENT';
    $scope = kontrol_id_resolve_identity_scope($settings);
    scope_expect($scope['sources'] === array('192.168.101.0/24', '192.168.103.0/24',
        '192.168.104.0/24'), 'new and nested aliases resolve without stale cache');
} finally {
    config_set_path('aliases/alias', $original_aliases);
    alias_make_table();
}

foreach (array('', '192.168.101.0/33', '192.168.101.20-192.168.101.10',
    'UnknownScopeAlias', "192.168.101.0/24\ninvalid") as $invalid) {
    $rejected = false;
    try {
        kontrol_id_resolve_identity_scope(array('identity_scope' => 'selected',
            'identity_scope_sources' => $invalid));
    } catch (Exception $error) {
        $rejected = true;
    }
    scope_expect($rejected, 'invalid or empty selection rejected');
}

echo "All scope validation tests passed; configuration was not saved.\n";
