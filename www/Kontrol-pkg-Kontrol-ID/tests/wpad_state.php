<?php
// Isolated state/filesystem regression test; never loads the appliance config.
$source = file_get_contents($argv[1] ?? __DIR__ . '/../files/usr/local/pkg/kontrol_id.inc');
$xml_path = $argv[2] ?? __DIR__ . '/../files/usr/local/pkg/kontrol_id.xml';
$test_config = array();
$test_audit = array();
function config_get_path($path, $default = null) { return $GLOBALS['test_config'][$path] ?? $default; }
function config_set_path($path, $value) { $GLOBALS['test_config'][$path] = $value; }
function write_config($message) { $GLOBALS['test_audit'][] = $message; }
function kontrol_id_get_settings() { return config_get_path('installedpackages/kontrolid/config/0', array()); }
function kontrol_id_set_settings($settings) { config_set_path('installedpackages/kontrolid/config/0', $settings); }
function kontrol_id_wpad_allowed_networks($settings) { return array('192.168.1.0/24'); }
function kontrol_id_wpad_domain($settings) { return 'example.test'; }
function kontrol_id_wpad_selected_interfaces($settings, $required = true) { return array('lan' => array('ip' => '192.168.1.1')); }
function kontrol_id_atomic_write($path, $content, $mode) {
    file_put_contents($path . '.tmp', $content);
    chmod($path . '.tmp', $mode);
    rename($path . '.tmp', $path);
}
function load_functions($source, $start, $end) {
    $a = strpos($source, 'function ' . $start . '(');
    $b = strpos($source, 'function ' . $end . '(', $a);
    if ($a === false || $b === false) { throw new Exception('Function block missing'); }
    eval(substr($source, $a, $b - $a));
}
function expect_wpad($condition, $description) {
    if (!$condition) { throw new Exception($description); }
    echo "PASS {$description}\n";
}
load_functions($source, 'kontrol_id_wpad_nginx_locations', 'kontrol_id_wpad_apply_files');
load_functions($source, 'kontrol_id_restore_unedited_general_settings', 'kontrol_id_extract_item');

$test_root = sys_get_temp_dir() . '/kontrol-wpad-state-' . bin2hex(random_bytes(6));
mkdir($test_root, 0700);
mkdir($test_root . '/backup', 0700);
define('KONTROL_ID_WPAD_FILE', $test_root . '/wpad.dat');
define('KONTROL_ID_WPAD_PROXY_LINK', $test_root . '/proxy.pac');
define('KONTROL_ID_WPAD_LEGACY_LINK', $test_root . '/wpad.da');
try {
    $pac = "function FindProxyForURL(url,host) { return 'DIRECT'; }\n";
    file_put_contents(KONTROL_ID_WPAD_FILE, $pac);
    chmod(KONTROL_ID_WPAD_FILE, 0640);
    symlink('wpad.dat', KONTROL_ID_WPAD_PROXY_LINK);
    symlink('wpad.dat', KONTROL_ID_WPAD_LEGACY_LINK);
    $before = array('wpad_enable' => '', 'wpad_file_owned' => '', 'http_proxy_port' => '8080');
    $backup = new SimpleXMLElement('<kontrol><installedpackages><kontrolid><config/></kontrolid></installedpackages></kontrol>');
    $node = $backup->installedpackages->kontrolid->config;
    foreach (array('wpad_enable' => 'on', 'wpad_file_owned' => 'on', 'wpad_pac' => base64_encode($pac),
        'wpad_interfaces' => 'lan', 'wpad_dhcp_ownership' => 'saved-state') as $key => $value) {
        $node->addChild($key, $value);
    }
    $backup->asXML($test_root . '/backup/config-123.xml');
    $recovered = kontrol_id_wpad_recover_settings($before, $test_root . '/backup');
    expect_wpad($recovered['wpad_file_owned'] === 'on' && $recovered['wpad_dhcp_ownership'] === 'saved-state',
        'matching trusted backup recovers WPAD ownership');
    expect_wpad($recovered['http_proxy_port'] === '8080', 'recovery preserves current General settings');
    file_put_contents(KONTROL_ID_WPAD_FILE, $pac . '// externally changed');
    expect_wpad(kontrol_id_wpad_recover_settings($before, $test_root . '/backup') === $before,
        'unmatched PAC is not adopted');
    file_put_contents(KONTROL_ID_WPAD_FILE, $pac);
    unlink(KONTROL_ID_WPAD_PROXY_LINK);
    symlink('other.dat', KONTROL_ID_WPAD_PROXY_LINK);
    expect_wpad(kontrol_id_wpad_recover_settings($before, $test_root . '/backup') === $before,
        'foreign compatibility link is not adopted');
    unlink(KONTROL_ID_WPAD_PROXY_LINK);
    symlink('wpad.dat', KONTROL_ID_WPAD_PROXY_LINK);
    $snapshot = kontrol_id_wpad_capture_path(KONTROL_ID_WPAD_FILE);
    file_put_contents(KONTROL_ID_WPAD_FILE, 'changed');
    chmod(KONTROL_ID_WPAD_FILE, 0600);
    kontrol_id_wpad_restore_path(KONTROL_ID_WPAD_FILE, $snapshot);
    clearstatcache();
    expect_wpad(kontrol_id_wpad_capture_path(KONTROL_ID_WPAD_FILE) === $snapshot,
        'rollback restores bytes, mode, uid and gid');

    $before = array('enable' => 'on', 'http_proxy_port' => '3128', 'wpad_enable' => 'on',
        'wpad_file_owned' => 'on', 'wpad_pac' => base64_encode($pac), 'ad_policy_mappings' => 'preserved');
    $test_config['installedpackages/kontrolid/config/0'] = array('enable' => '', 'http_proxy_port' => '8080');
    $fields = array();
    foreach (simplexml_load_file($xml_path)->fields->field as $field) {
        $fields[] = array('fieldname' => (string)$field->fieldname);
    }
    kontrol_id_restore_unedited_general_settings($before, $fields);
    $saved = kontrol_id_get_settings();
    expect_wpad($saved['wpad_file_owned'] === 'on' && $saved['wpad_pac'] === $before['wpad_pac'] &&
        $saved['ad_policy_mappings'] === 'preserved', 'General save retains WPAD and other-tab settings');
    expect_wpad($saved['enable'] === '' && $saved['http_proxy_port'] === '8080',
        'General edits and unchecked checkbox remain authoritative');
    expect_wpad(count($test_audit) === 1 && $test_audit[0] !== '', 'preservation has an explicit audit description');

    $test_config['installedpackages/kontrolid/config/0'] = array('wpad_enable' => 'on');
    foreach (array(array('https', '443', true), array('http', '80', false), array('http', '8080', true)) as $case) {
        $test_config['system/webgui/protocol'] = $case[0];
        $test_config['system/webgui/port'] = $case[1];
        $server = kontrol_id_plugin_nginx(array('section' => 'server'));
        expect_wpad(($server !== '') === $case[2], 'port 80 ownership with WebGUI ' . implode(':', array_slice($case, 0, 2)));
        if ($case[2]) {
            expect_wpad(strpos($server, 'listen 80;') !== false && strpos($server, 'location = /wpad.dat') !== false,
                'PAC has a plain HTTP listener');
        }
        expect_wpad(strpos(kontrol_id_plugin_nginx(array('section' => 'location')), 'application/x-ns-proxy-autoconfig') !== false,
            'PAC routes remain available on the existing WebGUI listener');
    }
} finally {
    foreach (array(KONTROL_ID_WPAD_PROXY_LINK, KONTROL_ID_WPAD_LEGACY_LINK, KONTROL_ID_WPAD_FILE,
        $test_root . '/backup/config-123.xml') as $path) { if (is_file($path) || is_link($path)) { unlink($path); } }
    rmdir($test_root . '/backup');
    rmdir($test_root);
}
echo "All WPAD state tests passed; appliance configuration was not loaded.\n";
