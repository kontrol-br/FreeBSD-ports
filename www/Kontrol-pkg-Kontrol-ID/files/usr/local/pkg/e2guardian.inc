<?php
/*
 * e2guardian.inc
 *
 * part of Unofficial packages for pfSense(R) softwate
 * Copyright (c) 2015-2023 Marcello Coutinho
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
require_once("config.inc");
require_once("functions.inc");
require_once("globals.inc");
require_once("interfaces.inc");
require_once("notices.inc");
require_once("pkg-utils.inc");
require_once("services.inc");
require_once("util.inc");
require_once("filter.inc");
require_once("gwlb.inc");
$pfs_version = substr(trim(file_get_contents("/etc/version")),0,3);

require_once("xmlrpc_client.inc");

/* Kontrol-ID owns the product navigation and managed authentication UI.  The
 * policy package keeps its independent implementation, but contributes its
 * pages to the single Kontrol-ID tab bar when the manager is installed. */
if (is_file('/usr/local/pkg/kontrol_id.inc') &&
    !function_exists('kontrol_id_adjust_package_tabs')) {
    require_once('/usr/local/pkg/kontrol_id.inc');
}
if (isset($pkg) && is_array($pkg) &&
    function_exists('kontrol_id_adjust_package_tabs')) {
    kontrol_id_adjust_package_tabs($pkg);
}

/*Chamadas array*/

if (!function_exists('e2g_log_info')) {
    function e2g_log_info($message) {
        syslog(LOG_INFO, $message);
    }
}

if (!function_exists('e2g_log_warning')) {
    function e2g_log_warning($message) {
        syslog(LOG_WARNING, $message);
    }
}

if (! function_exists("bp_in_array")) {
 function bp_in_array($field, $array) {
    if (is_array($array)) {
        return in_array($field,$array);
    } else {
        return false;
    }
 }
}

if (! function_exists("bp_array_key_exists")) {

 function bp_array_key_exists($field, $array) {
    if (is_array($array)) {
        return array_key_exists($field,$array);
    } else {
        return false;
    }
 }
}

if (!function_exists('e2g_flag_is_enabled')) {
    function e2g_flag_is_enabled($value): bool
    {
        if ($value === null) {
            return false;
        }

        $normalized = strtolower(trim((string)$value));
        return in_array($normalized, array('on', 'yes', 'true', '1'), true);
    }
}

if (!function_exists('e2g_ssl_intercept_is_enabled')) {
function e2g_ssl_intercept_is_enabled(array $config): bool
{
        if (isset($config['enablessl']) && e2g_flag_is_enabled($config['enablessl'])) {
            return true;
        }

        if (isset($config['ssl_proxy']) && e2g_flag_is_enabled($config['ssl_proxy'])) {
            return true;
        }

        return false;
    }
}

if (!function_exists('e2g_extract_certmanager_item')) {
    function e2g_extract_certmanager_item($certmanager_result)
    {
        if (!is_array($certmanager_result)) {
            return false;
        }

        if (array_key_exists('item', $certmanager_result)) {
            return is_array($certmanager_result['item']) ? $certmanager_result['item'] : false;
        }

        return $certmanager_result;
    }
}

function e2g_normalize_bypass_entries($list_string, $context = 'bypass list')
{
    $valid_entries = array();
    $invalid_entries = array();

    $parts = preg_split('/[;,\r\n]+/', (string)$list_string);
    foreach ($parts as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }

        if (is_alias($part)) {
            $valid_entries[] = '$' . $part;
            continue;
        }

        if (
            is_ipaddr($part) ||
            is_ipaddrv6($part) ||
            is_subnet($part) ||
            is_subnetv6($part)
        ) {
            $valid_entries[] = $part;
            continue;
        }

        if (is_hostname($part)) {
            $resolved_ips = array();
            $dns_records = @dns_get_record($part, DNS_A + DNS_AAAA);
            if (is_array($dns_records)) {
                foreach ($dns_records as $record) {
                    if (!empty($record['ip'])) {
                        $resolved_ips[] = $record['ip'];
                    }
                    if (!empty($record['ipv6'])) {
                        $resolved_ips[] = $record['ipv6'];
                    }
                }
            }

            $resolved_ips = array_unique($resolved_ips);
            if (!empty($resolved_ips)) {
                foreach ($resolved_ips as $resolved_ip) {
                    $valid_entries[] = $resolved_ip;
                }
                continue;
            }
        }

        $invalid_entries[] = $part;
    }

    if (!empty($invalid_entries)) {
        $invalid_as_string = implode(', ', $invalid_entries);
        log_error("[Kontrol-ID] Ignoring invalid {$context} entr" . (count($invalid_entries) > 1 ? 'ies' : 'y') . ": {$invalid_as_string}");
    }

    return $valid_entries;
}

function e2g_sanitize_bypass_field($list_string, $context = 'bypass list')
{
    $allowed_pattern = '/[^A-Za-z0-9\-\._:;\/$]/u';
    $sanitized_parts = array();
    $removed = array();

    foreach (preg_split('/[;,\r\n]+/', (string)$list_string) as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }

        $clean = preg_replace($allowed_pattern, '', $part);
        if ($clean === '') {
            $removed[] = $part;
            continue;
        }

        if ($clean !== $part) {
            $removed[] = $part;
        }

        $sanitized_parts[] = $clean;
    }

    if (!empty($removed)) {
        $removed_as_string = implode(', ', $removed);
        log_error("[Kontrol-ID] Removed invalid characters from {$context}: {$removed_as_string}");
    }

    return implode(';', $sanitized_parts);
}

function e2g_copy_sample_if_needed($sample_path, $target_path, array $options = array())
{
    $defaults = array(
        'require_strings' => array(),
        'force' => false,
        'compare_hash' => false,
        'backup_suffix' => '.pre54',
        'log_prefix' => '[Kontrol-ID]'
    );
    $options += $defaults;

    if (!is_file($sample_path)) {
        return false;
    }

    $needs_update = $options['force'] || !is_file($target_path);

    $target_contents = '';
    if (!$needs_update) {
        $target_contents = @file_get_contents($target_path);
        if ($target_contents === false) {
            $needs_update = true;
        }
    }

    if (!$needs_update && !empty($options['require_strings'])) {
        foreach ((array)$options['require_strings'] as $needle) {
            if (strpos((string)$target_contents, (string)$needle) === false) {
                $needs_update = true;
                break;
            }
        }
    }

    if (!$needs_update && $options['compare_hash'] === true) {
        $needs_update = (hash_file('sha256', $target_path) !== hash_file('sha256', $sample_path));
    }

    if (!$needs_update) {
        return false;
    }

    $target_dir = dirname($target_path);
    if (!is_dir($target_dir) && !@mkdir($target_dir, 0755, true) && !is_dir($target_dir)) {
        log_error("{$options['log_prefix']} Unable to create directory {$target_dir} while updating " . basename($target_path));
        return false;
    }

    if (is_file($target_path) && !empty($options['backup_suffix'])) {
        @copy($target_path, $target_path . $options['backup_suffix']);
    }

    if (@copy($sample_path, $target_path) !== true) {
        log_error("{$options['log_prefix']} Failed to update {$target_path} from sample " . basename($sample_path));
        return false;
    }

    @chmod($target_path, 0640);
    e2g_log_info("{$options['log_prefix']} Updated {$target_path} from sample " . basename($sample_path));

    return true;
}

if (version_compare(PHP_VERSION, "7.3") < 0 && !function_exists("is_countable")) {
    function is_countable($var): bool{
        return (is_array($var) || is_object($var) || is_iterable($var) || $var instanceof Countable);
    }
}

$shortcut_section = "e2guardian";

$pf_version = substr(trim(file_get_contents("/etc/version")), 0, 3);

if (!defined('E2GUARDIAN_DIR')) {
    define('E2GUARDIAN_DIR', '/usr/local');
}
if (!defined('E2GUARDIAN_ETCDIR')) {
    define('E2GUARDIAN_ETCDIR', E2GUARDIAN_DIR . '/etc/e2guardian');
}
if (!defined('E2GUARDIAN_PKGDIR')) {
    define('E2GUARDIAN_PKGDIR', E2GUARDIAN_DIR . '/pkg');
}
if (!defined('E2GUARDIAN_WWWDIR')) {
    define('E2GUARDIAN_WWWDIR', E2GUARDIAN_DIR . '/www');
}
if (!defined('E2GUARDIAN_SBINDIR')) {
    define('E2GUARDIAN_SBINDIR', E2GUARDIAN_DIR . '/sbin');
}
if (!defined('E2GUARDIAN_BINDIR')) {
    define('E2GUARDIAN_BINDIR', E2GUARDIAN_DIR . '/bin');
}
if (!defined('E2GUARDIAN_RCDIR')) {
    define('E2GUARDIAN_RCDIR', E2GUARDIAN_DIR . '/etc/rc.d');
}
if (!defined('E2GUARDIAN_SHAREDIR')) {
    define('E2GUARDIAN_SHAREDIR', E2GUARDIAN_DIR . '/share/e2guardian');
}
if (!defined('E2GUARDIAN_CERTSDIR')) {
    define('E2GUARDIAN_CERTSDIR', E2GUARDIAN_DIR . '/share/certs');
}
if (!defined('E2GUARDIAN_LIBEXECDIR')) {
    define('E2GUARDIAN_LIBEXECDIR', E2GUARDIAN_DIR . '/libexec');
}
if (!defined('E2GUARDIAN_SQUIDCONFDIR')) {
    define('E2GUARDIAN_SQUIDCONFDIR', E2GUARDIAN_DIR . '/etc/squid');
}
if (!defined('E2GUARDIAN_SQUIDLIBEXECDIR')) {
    define('E2GUARDIAN_SQUIDLIBEXECDIR', E2GUARDIAN_LIBEXECDIR . '/squid');
}
if (!defined('KONTROL_ID_POLICY_MODE')) {
    define('KONTROL_ID_POLICY_MODE', true);
}
if (!defined('KONTROL_ID_SERVICE_SCRIPT')) {
    define('KONTROL_ID_SERVICE_SCRIPT', E2GUARDIAN_RCDIR . '/kontrol_id');
}
if (!defined('KONTROL_ID_PIDFILE')) {
    define('KONTROL_ID_PIDFILE', '/var/run/kontrol-id.pid');
}
if (!defined('KONTROL_ID_LANGUAGE_RESTART_FILE')) {
    define('KONTROL_ID_LANGUAGE_RESTART_FILE', '/var/run/kontrol-id-language-restart');
}
if (!defined('KONTROL_ID_LOGDIR')) {
    define('KONTROL_ID_LOGDIR', '/var/log/kontrol-id');
}
if (!defined('KONTROL_ID_ACCESS_LOG')) {
    define('KONTROL_ID_ACCESS_LOG', KONTROL_ID_LOGDIR . '/kontrol-id-access.log');
}
if (!defined('KONTROL_ID_REQUEST_LOG')) {
    define('KONTROL_ID_REQUEST_LOG', KONTROL_ID_LOGDIR . '/kontrol-id-request.log');
}
if (!defined('KONTROL_ID_STATS_LOG')) {
    define('KONTROL_ID_STATS_LOG', KONTROL_ID_LOGDIR . '/kontrol-id-stats.log');
}
if (!defined('KONTROL_ID_DENIED_LOG')) {
    define('KONTROL_ID_DENIED_LOG', KONTROL_ID_LOGDIR . '/kontrol-id-denied.log');
}
if (!defined('KONTROL_ID_SERVICE_LOG')) {
    define('KONTROL_ID_SERVICE_LOG', KONTROL_ID_LOGDIR . '/kontrol-id-service.log');
}
if (!defined('KONTROL_ID_ENGINE_BINARY')) {
    define('KONTROL_ID_ENGINE_BINARY',
        is_executable(E2GUARDIAN_SBINDIR . '/kontrol-id') ?
        E2GUARDIAN_SBINDIR . '/kontrol-id' : E2GUARDIAN_SBINDIR . '/e2guardian');
}

function kontrol_id_migrate_log_files() {
    $legacy_dir = '/var/log/e2guardian';
    if (!is_dir(KONTROL_ID_LOGDIR)) {
        @mkdir(KONTROL_ID_LOGDIR, 0750, true);
    }
    if (!is_dir($legacy_dir) || !is_dir(KONTROL_ID_LOGDIR)) {
        return;
    }

    $log_map = array(
        'access.log' => basename(KONTROL_ID_ACCESS_LOG),
        'request.log' => basename(KONTROL_ID_REQUEST_LOG),
        'dstats.log' => basename(KONTROL_ID_STATS_LOG),
        'denied.log' => basename(KONTROL_ID_DENIED_LOG),
        'start.log' => basename(KONTROL_ID_SERVICE_LOG),
        'debuge2' => 'kontrol-id-error.log'
    );
    foreach ($log_map as $legacy_name => $new_name) {
        foreach ((array)(glob($legacy_dir . '/' . $legacy_name . '*') ?: array()) as $legacy_path) {
            $suffix = substr(basename($legacy_path), strlen($legacy_name));
            if ($suffix !== '' && !preg_match('/^\.[0-9]+(?:\.gz)?$/', $suffix)) {
                continue;
            }
            $new_path = KONTROL_ID_LOGDIR . '/' . $new_name . $suffix;
            if (!file_exists($new_path)) {
                @rename($legacy_path, $new_path);
            }
        }
    }
}

if ($_POST['clear_cert_cache'] == 'clear_cert_cache') {
    //clear MITM cert cache data
    $tc_dir = E2GUARDIAN_ETCDIR . "/ssl/generatedcerts";
    if (e2g_delTree($tc_dir)) {
        mkdir ($tc_dir, "0755", true);
        mwexec_bg(KONTROL_ID_ENGINE_BINARY . " -Q");
        clear_subsystem_dirty('e2guardian');
    }
}

if ($_POST['e2g_export_settings'] == 'e2g_export_settings') {
    $export_name = 'kontrol-id-config-' . date('Ymd-His') . '.xml';
    $xml_payload = e2guardian_export_settings_xml();

    header('Content-Type: application/xml');
    header('Content-Disposition: attachment; filename="' . $export_name . '"');
    header('Content-Length: ' . strlen($xml_payload));
    echo $xml_payload;
    exit;
}

if ($_POST['e2g_import_settings'] == 'e2g_import_settings') {
    $input_errors = array();
    $payload = trim((string)($_POST['e2g_import_payload'] ?? ''));

    if ($payload === '') {
        $input_errors[] = gettext('Choose a valid Kontrol-ID XML export file before importing.');
    } elseif (e2guardian_import_settings_xml($payload, $input_errors)) {
        write_config('Kontrol-ID package settings imported.');
        sync_package_e2guardian();
        e2guardian_start('yes');
        file_notice('Kontrol-ID', gettext('Import completed successfully.'), gettext('Kontrol-ID settings were imported and applied.'), 'success');
    }

    foreach ($input_errors as $error) {
        file_notice('Kontrol-ID', $error, gettext('Failed to import Kontrol-ID settings.'), 'danger');
    }
}

function e2g_delTree($dir) {
    if (! is_dir($dir)) {
    return false;
    }
    //at least two slashes, two dirs and 10 char long
    if(preg_match("@/\w+/\w+@", $dir) && strlen($dir) > 10) {
        $files = array_diff(scandir($dir), array('.', '..'));

        foreach ($files as $file) {
            (is_dir("$dir/$file")) ? e2g_delTree("$dir/$file") : unlink("$dir/$file");
        }

        return rmdir($dir);
    } else {
        return false;
    }
}

// Fold only the account token. Never lowercase an administrator's comments.
// Lists are independent: a ban and an exception must both reach the engine.
function kid_normalize_user_lines($text, &$names = null) {
    $names = array();
    $output = array();
    foreach (preg_split('/\r\n?|\n/', (string)$text) as $line) {
        if (!preg_match('/^\s*([^\s#]+)(.*)$/D', $line, $parts)) {
            $output[] = $line;
            continue;
        }
        $name = mb_strtolower($parts[1], 'UTF-8');
        if (isset($names[$name])) {
            // Retain notes on a duplicate as a separate comment.
            $note = ltrim($parts[2], " \t#");
            if ($note !== '') {
                $output[] = '# ' . $note;
            }
            continue;
        }
        $names[$name] = true;
        $output[] = $name . $parts[2];
    }
    return implode("\n", $output);
}

function kid_validate_user_lists(&$post, $groups, &$input_errors) {
    $owners = array();
    foreach (array('exceptionuserlist', 'banneduserlist') as $key) {
        if (isset($post[$key])) {
            $post[$key] = kid_normalize_user_lines($post[$key]);
        }
    }
    foreach ($groups as $group) {
        $key = strtolower((string)($group['name'] ?? ''));
        if ($key === '' || !isset($post[$key])) {
            continue;
        }
        $post[$key] = kid_normalize_user_lines($post[$key], $names);
        foreach ($names as $name => $_) {
            if (isset($owners[$name]) && $owners[$name] !== $key) {
                $input_errors[] = sprintf(
                    'User "%s" is already assigned to another policy group. Use only one group per username.',
                    htmlspecialchars((string)$name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
                );
                return;
            }
            $owners[$name] = $key;
        }
    }
}

function e2_text_area_decode($text) {
        return preg_replace('/\r\n/', "\n", base64_decode($text));
}

function e2g_block_template_catalog() {
    return array(
        'kontrol_dark' => 'kontrol-id-block-template.html',
        'aurora' => 'kontrol-id-block-template-aurora.html',
        'corporate' => 'kontrol-id-block-template-corporate.html',
        'signal' => 'kontrol-id-block-template-signal.html'
    );
}

function e2g_block_template_path($template_id) {
    $catalog = e2g_block_template_catalog();
    if (!isset($catalog[$template_id])) {
        return false;
    }

    return E2GUARDIAN_PKGDIR . '/' . $catalog[$template_id];
}

function e2g_block_runtime_template_path($language) {
    // The engine owns template.html and replaces it during package upgrades.
    // Keep the GUI-generated page in a separate, unowned runtime file.
    return E2GUARDIAN_SHAREDIR . '/languages/' . $language . '/kontrol-id-block.html';
}

function e2g_render_block_portal_link($html, $settings, $language) {
    $marker = '<!--KONTROL_ACCESS_PORTAL-->';
    if (!str_contains($html, $marker)) {
        return $html;
    }
    $button = '';
    if (kontrol_id_access_enabled($settings)) {
        try {
            $url = kontrol_id_access_portal_url($settings);
        } catch (Exception $e) {
            // An incomplete restored portal must not prevent applying filtering policy.
            return str_replace($marker, '', $html);
        }
        $parts = parse_url($url);
        if (!empty($parts['host']) && strtolower($parts['scheme'] ?? '') === 'https' &&
            !isset($parts['user']) && !isset($parts['pass']) && filter_var($url, FILTER_VALIDATE_URL)) {
            $labels = array(
                'ukenglish' => 'Sign in to the portal', 'ptbrazilian' => 'Entrar no portal',
                'portuguese' => 'Entrar no portal', 'arspanish' => 'Acceder al portal',
                'mxspanish' => 'Acceder al portal', 'spanish' => 'Acceder al portal',
                'bulgarian' => 'Вход в портала', 'chinesebig5' => '登入入口網站',
                'chinesegb2312' => '登录门户', 'czech' => 'Přihlásit se k portálu',
                'danish' => 'Log ind på portalen', 'dutch' => 'Aanmelden bij het portaal',
                'french' => 'Se connecter au portail', 'german' => 'Am Portal anmelden',
                'hebrew' => 'כניסה לפורטל', 'hungarian' => 'Bejelentkezés a portálra',
                'indonesian' => 'Masuk ke portal', 'italian' => 'Accedi al portale',
                'japanese' => 'ポータルにログイン', 'lithuanian' => 'Prisijungti prie portalo',
                'malay' => 'Log masuk ke portal', 'polish' => 'Zaloguj się do portalu',
                'russian-1251' => 'Войти на портал', 'russian-koi8-r' => 'Войти на портал',
                'slovak' => 'Prihlásiť sa do portálu', 'swedish' => 'Logga in på portalen',
                'turkish' => 'Portala giriş yap'
            );
            // The engine expands hyphen-delimited tokens after loading this HTML.
            $href = str_replace('-', '&#45;', htmlspecialchars($url, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'));
            $button = '<a class="button" rel="noreferrer" href="' . $href . '">' .
                ($labels[$language] ?? $labels['ukenglish']) . '</a>';
        }
    }
    return str_replace($marker, $button, $html);
}

function e2g_detect_block_template($html) {
    $markers = array(
        'kontrol-dark-v1' => 'kontrol_dark',
        'v2' => 'kontrol_dark',
        'aurora-v1' => 'aurora',
        'corporate-v1' => 'corporate',
        'signal-v1' => 'signal'
    );
    foreach ($markers as $marker => $template_id) {
        if (strpos((string)$html, 'data-kontrol-id-block-page="' . $marker . '"') !== false) {
            return $template_id;
        }
    }

    if (strpos((string)$html, 'function NiftyCheck()') !== false &&
        (strpos((string)$html, 'KONTROL - Accesso Negado') !== false ||
         strpos((string)$html, '<Table Border="0"') !== false)) {
        return 'kontrol_dark';
    }

    return false;
}

function e2g_normalize_category_key(array $parts) {
        $normalized = array();
        foreach ($parts as $part) {
                $part = strtolower(trim((string)$part));
                $part = preg_replace('/[^a-z0-9]+/i', '_', $part);
                $part = trim($part, '_');
                if ($part !== '') {
                        $normalized[] = $part;
                }
        }

        return implode('_', $normalized);
}

function e2g_title_case($string) {
        $string = str_replace('_', ' ', strtolower((string)$string));

        return ucwords($string);
}

function e2g_humanize_type_label($type) {
        $map = array(
                'urls' => 'URLs',
                'url' => 'URL',
                'domains' => 'Domains',
                'domain' => 'Domain',
                'weighted' => 'Weighted',
                'exception' => 'Exception',
                'expression' => 'Expression',
                'banned' => 'Banned'
        );
        $type = strtolower($type);

        return $map[$type] ?? ucwords(str_replace('_', ' ', $type));
}

function e2g_ensure_category_comment($file_path, $category_key) {
        if ($category_key === '' || !is_file($file_path)) {
                return;
        }

        $comment = '#listcategory: "' . $category_key . '"';
        $handle = fopen($file_path, 'c+b');
        if ($handle === false) {
                return;
        }

        if (!flock($handle, LOCK_EX)) {
                fclose($handle);
                return;
        }

        fseek($handle, 0, SEEK_END);
        $size = ftell($handle);
        $tail_length = ($size !== false) ? min(8192, $size) : 0;
        $tail = '';

        if ($tail_length > 0) {
                fseek($handle, -$tail_length, SEEK_END);
                $tail = fread($handle, $tail_length);
                if ($tail !== false && strpos($tail, $comment) !== false) {
                        flock($handle, LOCK_UN);
                        fclose($handle);
                        return;
                }

                if ($tail !== false && $tail !== '' && substr($tail, -1) !== "\n") {
                        fseek($handle, 0, SEEK_END);
                        fwrite($handle, PHP_EOL);
                } else {
                        fseek($handle, 0, SEEK_END);
                }
        }

        fwrite($handle, $comment . PHP_EOL);
        flock($handle, LOCK_UN);
        fclose($handle);
}

function e2g_extract_xml_type($filename) {
        $name = preg_replace('/\.[^.]+$/', '', (string)$filename);
        if ($name === '') {
                return '';
        }

        $parts = explode('_', $name);
        if (preg_match('/^[a-z0-9]+$/i', $parts[0])) {
                return strtolower($parts[0]);
        }

        return '';
}

function e2g_parse_blacklist_metadata($blacklist_root) {
        $metadata = array();
        $usage_file = $blacklist_root . '/global_usage';
        if (!is_file($usage_file) || !is_readable($usage_file)) {
                return $metadata;
        }

        $handle = fopen($usage_file, 'rb');
        if ($handle === false) {
                return $metadata;
        }

        $current = null;
        while (!feof($handle)) {
                $line = fgets($handle);
                if ($line === false) {
                        break;
                }
                $trimmed = trim($line);
                if ($trimmed === '') {
                        $current = null;
                        continue;
                }

                if (preg_match('/^NAME\s*:\s*(.+)$/', $line, $matches)) {
                        $raw = trim($matches[1]);
                        $parts = array_map('trim', explode('/', $raw));
                        $key = e2g_normalize_category_key($parts);
                        if ($key === '') {
                                $key = e2g_normalize_category_key(array($raw));
                        }
                        if ($key === '') {
                                $current = null;
                                continue;
                        }

                        $metadata[$key] = array(
                                'id' => $key,
                                'raw' => $raw,
                                'name_en' => '',
                                'desc_en' => '',
                                'names' => array(),
                                'descriptions' => array(),
                                'default_type' => ''
                        );
                        $current = $key;
                        continue;
                }

                if ($current === null || !isset($metadata[$current])) {
                        continue;
                }

                if (preg_match('/^DEFAULT_TYPE\s*:\s*(.+)$/', $line, $matches)) {
                        $metadata[$current]['default_type'] = trim($matches[1]);
                } elseif (preg_match('/^NAME\s+([A-Z]{2})\s*:\s*(.*)$/', $line, $matches)) {
                        $lang = strtolower($matches[1]);
                        $value = trim($matches[2]);
                        $metadata[$current]['names'][$lang] = $value;
                        if ($lang === 'en' && $value !== '') {
                                $metadata[$current]['name_en'] = $value;
                        }
                } elseif (preg_match('/^DESC\s+([A-Z]{2})\s*:\s*(.*)$/', $line, $matches)) {
                        $lang = strtolower($matches[1]);
                        $value = trim($matches[2]);
                        $metadata[$current]['descriptions'][$lang] = $value;
                        if ($lang === 'en' && $value !== '') {
                                $metadata[$current]['desc_en'] = $value;
                        }
                }
        }

        fclose($handle);

        return $metadata;
}

function e2g_register_list_file(array &$collection, $group, array $category_parts, $file_path, $file_name, $liston, array $metadata) {
        $category_key = e2g_normalize_category_key($category_parts);
        if ($category_key === '') {
                $category_key = e2g_normalize_category_key(array(preg_replace('/\.[^.]+$/', '', (string)$file_name)));
        }

        $xml_type = e2g_extract_xml_type($file_name);
        if ($xml_type === '') {
                return;
        }

        e2g_ensure_category_comment($file_path, $category_key);

        $category_display = $category_key;
        if ($category_key !== '' && isset($metadata[$category_key]) && $metadata[$category_key]['name_en'] !== '') {
                $category_display = $metadata[$category_key]['name_en'];
        } else {
                $category_display = e2g_title_case($category_display);
        }

        $type_label = e2g_humanize_type_label($xml_type);
        $entry = array(
                'descr' => trim($category_display . ' - ' . $type_label),
                'list'  => $category_key,
                'file'  => $file_path
        );

        $collection[$group][$xml_type][] = $entry;
        if ($group === 'blacklists' && $liston === 'both') {
                $collection['whitelists'][$xml_type][] = $entry;
        }
}

function e2g_collect_category(array &$collection, $group_dir, $group, array $category_parts, $liston, array $metadata) {
        $relative_path = implode('/', $category_parts);
        $directory = $group_dir . '/' . $relative_path;
        if (!is_dir($directory)) {
                return;
        }

        $entries = array_diff(scandir($directory), array('.', '..'));
        foreach ($entries as $entry) {
                $entry_path = $directory . '/' . $entry;
                if (is_dir($entry_path)) {
                        $next_parts = $category_parts;
                        $next_parts[] = $entry;
                        e2g_collect_category($collection, $group_dir, $group, $next_parts, $liston, $metadata);
                } else {
                        e2g_register_list_file($collection, $group, $category_parts, $entry_path, $entry, $liston, $metadata);
                }
        }
}

function e2g_unique_entries(array $entries) {
        $unique = array();
        foreach ($entries as $entry) {
                if (!isset($entry['file'])) {
                        continue;
                }
                $unique[$entry['file']] = $entry;
        }

        return array_values($unique);
}

function e2g_check_sched($iface_sched){
    global $config, $e2g_sched_in_use;
    $a_schedules = $config['schedules']/*['schedule']*/;
    $e2g_scd = true;
    foreach ($a_schedules as $schedule){
        if ($schedule['name'] == $iface_sched && $iface_sched <> 'Always active') {
            $e2g_scd = filter_get_time_based_rule_status($schedule);
        }
    }
    $e2g_sched_in_use[$iface_sched] = $e2g_scd;
}

function e2g_check_logdeniedcgi($logdeniedcgi) {
    $e2g_file = E2GUARDIAN_WWWDIR . "/e2gerror.php";
    if ($logdeniedcgi == 'on') {
        $e2g_log = KONTROL_ID_DENIED_LOG;
    } else {
         $e2g_log = "none";
    }
    exec("/usr/bin/sed -i 'bak' \"s@LOG_DENIED', '.*'@LOG_DENIED', '$e2g_log'@\" $e2g_file",$out);
    foreach (glob(E2GUARDIAN_WWWDIR . "/wpad*/e2gerror.php") as $e2g_wpad) {
        copy ($e2g_file, $e2g_wpad);
    }
}

function e2g_watchdog_script($wpid, $wcmd, $winfo){
    $wlog = KONTROL_ID_SERVICE_LOG;
    $wprocess = ($winfo == "e2guardian" ? "^/usr/local/sbin/(kontrol-id|e2guardian)([[:space:]]|$)" : "");
    $wscript = <<<EOF
# watchdog script for {$winfo}
    if [ -f {$wpid} ]; then
        wpid_value=\$(/bin/cat {$wpid} 2>/dev/null)
        if [ -n "\${wpid_value}" ] && /bin/kill -0 "\${wpid_value}" 2>/dev/null; then
            :
        elif [ -n "{$wprocess}" ] && /usr/bin/pgrep -f "{$wprocess}" >/dev/null 2>&1; then
            :
        else
            {$wcmd}
            echo "\$(date) {$winfo} start" >> {$wlog}
        fi
    else
        if [ -n "{$wprocess}" ] && /usr/bin/pgrep -f "{$wprocess}" >/dev/null 2>&1; then
            :
        else
            {$wcmd}
            echo "\$(date) {$winfo} start" >> {$wlog}
        fi
    fi
EOF;
    return($wscript);
}

function dg_get_real_interface_address($iface) {
    global $config;
    $iface = convert_friendly_interface_to_real_interface_name($iface);
    $line = trim(shell_exec("ifconfig $iface | grep inet | grep -v inet6"));
    list($dummy, $ip, $dummy2, $netmask) = explode(" ", $line);
    return array($ip, long2ip(hexdec($netmask)));
}

function check_ca_hashes() {
    global $config, $g;

    //check certificates
    $cert_count = 0;
    if (is_dir(E2GUARDIAN_CERTSDIR)) {
                if ($handle = opendir(E2GUARDIAN_CERTSDIR)) {
            while (false !== ($file = readdir($handle))) {
                if (preg_match ("/\d+.0/", $file)) {
                    $cert_count++;
                }
            }
        }
    }
    closedir($handle);
    if ($cert_count < 10) {
        //create ca-root hashes from ca-root-nss package
        log_error("Creating root certificate bundle hashes from the Mozilla Project");
        $cas = file(E2GUARDIAN_CERTSDIR . '/ca-root-nss.crt');
        $cert = 0;
        foreach ($cas as $ca) {
            if (preg_match("/--BEGIN CERTIFICATE--/", $ca)) {
                $cert = 1;
            }
            if ($cert == 1) {
                $crt .= $ca;
            }
            if (preg_match("/-END CERTIFICATE-/", $ca)) {
                file_put_contents("/tmp/cert.pem", $crt, LOCK_EX);
                $cert_hash = array();
                exec("/usr/bin/openssl x509 -hash -noout -in /tmp/cert.pem", $cert_hash);
                file_put_contents(E2GUARDIAN_CERTSDIR . "/". $cert_hash[0] . ".0", $crt, LOCK_EX);
                $crt = "";
                $cert = 0;
            }
        }
    }
}

function e2guardian_get_gateway_options() {
    global $config;
    $options = array();
    $options[] = array(
        'name' => 'default (System Default Route)',
        'value' => 'default'
    );

    if (function_exists('get_gateways')) {
        $gws = get_gateways();
    } elseif (function_exists('return_gateways_array')) {
        $gws = return_gateways_array();
    } else {
        $gws = array();
    }

    if (is_array($gws)) {
        foreach ($gws as $gwname => $gw) {
            if (($gw['ipprotocol'] ?? 'inet') !== 'inet') {
                continue;
            }
            $name = $gw['name'] ?? $gwname;
            if ($name === '' || $name === 'Null4' || $name === 'Null6') {
                continue;
            }
            $gw_ip = $gw['gateway'] ?? '';
            $if_descr = $gw['friendlyifdescr'] ?? ($gw['friendlyiface'] ?? '');
            $label = "{$name}";
            if ($if_descr !== '' || $gw_ip !== '') {
                $label .= " (" . trim("{$if_descr} {$gw_ip}") . ")";
            }
            $options[] = array(
                'name' => "Gateway: {$label}",
                'value' => $name
            );
        }
    }

    $gwgroups = is_array($config['gateways']['gateway_group'] ?? null) ? $config['gateways']['gateway_group'] : array();
    foreach ($gwgroups as $gwg) {
        if (!is_array($gwg) || empty($gwg['name'])) {
            continue;
        }
        $gname = $gwg['name'];
        $descr = !empty($gwg['descr']) ? " - {$gwg['descr']}" : "";
        $options[] = array(
            'name' => "Gateway Group: {$gname}{$descr}",
            'value' => $gname
        );
    }

    return $options;
}

function e2guardian_expand_ip_spec($raw_value) {
    global $config;
    $out = array();
    $tokens = preg_split('/[\s,;]+/', trim((string)$raw_value));
    $aliases = is_array($config['aliases']['alias'] ?? null) ? $config['aliases']['alias'] : array();
    $alias_map = array();
    foreach ($aliases as $al) {
        if (!empty($al['name']) && !empty($al['address'])) {
            $alias_map[$al['name']] = $al;
        }
    }

    foreach ($tokens as $tok) {
        $tok = ltrim(trim($tok), '$');
        if ($tok === '') {
            continue;
        }
        if (isset($alias_map[$tok])) {
            $al_addrs = preg_split('/\s+/', trim((string)$alias_map[$tok]['address']));
            foreach ($al_addrs as $addr) {
                $addr = trim($addr);
                if ($addr === '') {
                    continue;
                }
                if (is_ipaddrv4($addr) || is_subnetv4($addr) || preg_match('/^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$/', $addr)) {
                    $out[] = $addr;
                } elseif (is_hostname($addr)) {
                    $recs = @dns_get_record($addr, DNS_A);
                    if (is_array($recs)) {
                        foreach ($recs as $r) {
                            if (!empty($r['ip']) && is_ipaddrv4($r['ip'])) {
                                $out[] = $r['ip'];
                            }
                        }
                    }
                }
            }
        } else {
            $out[] = $tok;
        }
    }

    return implode(',', array_unique($out));
}

function e2guardian_collect_gateway_metadata() {
    global $config;
    $gateways_meta = array();

    if (function_exists('get_gateways')) {
        $gws = get_gateways();
    } elseif (function_exists('return_gateways_array')) {
        $gws = return_gateways_array();
    } else {
        $gws = array();
    }
    $gw_status = function_exists('return_gateways_status') ? return_gateways_status(true) : array();

    $tos_index = 1;
    if (is_array($gws)) {
        foreach ($gws as $gwname => $gw) {
            if (($gw['ipprotocol'] ?? 'inet') !== 'inet') {
                continue;
            }
            $name = $gw['name'] ?? $gwname;
            if ($name === '' || $name === 'Null4' || $name === 'Null6') {
                continue;
            }
            $friendly_if = $gw['friendlyiface'] ?? ($gw['interface'] ?? '');
            $real_if = $gw['interface'] ?? '';
            if ($real_if === '' || isset($config['interfaces'][$real_if])) {
                $real_if = get_real_interface($friendly_if);
            }
            $local_ip = get_interface_ip($friendly_if);
            $sn = get_interface_subnet($friendly_if);
            if (empty($local_ip) && !empty($real_if)) {
                $if_det = dg_get_real_interface_address($friendly_if);
                if (!empty($if_det[0])) {
                    $local_ip = $if_det[0];
                }
            }
            $gw_ip = $gw['gateway'] ?? '';
            if ($gw_ip === 'dynamic' || !is_ipaddrv4($gw_ip)) {
                $gw_ip = get_interface_gateway($friendly_if);
            }
            if (!is_ipaddrv4($local_ip) || !is_ipaddrv4($gw_ip) || empty($real_if)) {
                continue;
            }

            $tos_val = ($tos_index * 4) & 0xFC;
            if ($tos_val == 0) {
                $tos_val = 4;
            }
            $tos_index++;
            if ($tos_index > 60) {
                $tos_index = 1;
            }

            $is_up = true;
            if (isset($gw['force_down'])) {
                $is_up = false;
            } elseif (isset($gw_status[$name]['status'])) {
                $st = strtolower((string)$gw_status[$name]['status']);
                if ($st !== 'online' && $st !== 'none') {
                    $is_up = false;
                }
            }

            $subnet_cidr = '';
            if (is_ipaddrv4($local_ip) && is_numeric($sn) && $sn > 0 && $sn <= 32) {
                $subnet_cidr = gen_subnet($local_ip, $sn) . '/' . $sn;
            }

            $gateways_meta[$name] = array(
                'name' => $name,
                'friendly_if' => $friendly_if,
                'real_if' => $real_if,
                'local_ip' => $local_ip,
                'subnet_cidr' => $subnet_cidr,
                'gw_ip' => $gw_ip,
                'tos' => $tos_val,
                'tos_hex' => sprintf('0x%02x', $tos_val),
                'weight' => (isset($gw['weight']) && is_numeric($gw['weight']) && $gw['weight'] > 0) ? (int)$gw['weight'] : 1,
                'up' => $is_up
            );
        }
    }

    return $gateways_meta;
}

function e2guardian_write_gateway_rules_file() {
    global $config;
    $e2guardian_dir = E2GUARDIAN_ETCDIR;
    $lists_dir = $e2guardian_dir . "/lists";
    if (!is_dir($lists_dir)) {
        @mkdir($lists_dir, 0755, true);
    }
    $gw_file = $lists_dir . "/gatewayrules";

    $rules_cfg = array();
    if (isset($config['installedpackages']['e2guardiangateways']['config']) &&
        is_array($config['installedpackages']['e2guardiangateways']['config'])) {
        $rules_cfg = $config['installedpackages']['e2guardiangateways']['config'];
    }

    $active_rules = array();
    foreach ($rules_cfg as $rule) {
        if (!is_array($rule)) {
            continue;
        }
        if (!e2g_flag_is_enabled($rule['enabled'] ?? '')) {
            continue;
        }
        $active_rules[] = $rule;
    }

    if (empty($active_rules)) {
        file_put_contents($gw_file, "# Outbound Gateway Policy Rules (no active rules configured)\n", LOCK_EX);
        return;
    }

    $gateways_meta = e2guardian_collect_gateway_metadata();
    $lines = array();
    $lines[] = "# Do not edit this file manually.";
    $lines[] = "# Generated by Kontrol-ID package on " . date('c');

    foreach ($gateways_meta as $gw) {
        $up_str = $gw['up'] ? 'up' : 'down';
        $lines[] = "GATEWAY|{$gw['name']}|{$gw['real_if']}|{$gw['local_ip']}|{$gw['gw_ip']}|{$gw['tos_hex']}|{$up_str}";
    }

    $gwgroups = is_array($config['gateways']['gateway_group'] ?? null) ? $config['gateways']['gateway_group'] : array();
    foreach ($gwgroups as $gwg) {
        if (!is_array($gwg) || empty($gwg['name']) || empty($gwg['item']) || !is_array($gwg['item'])) {
            continue;
        }
        $gname = $gwg['name'];
        $member_specs = array();
        foreach ($gwg['item'] as $item_str) {
            $parts = explode('|', (string)$item_str);
            $m_gw = trim($parts[0] ?? '');
            $m_tier = isset($parts[1]) && is_numeric($parts[1]) ? (int)$parts[1] : 1;
            if ($m_gw === '' || !isset($gateways_meta[$m_gw])) {
                continue;
            }
            $m_weight = $gateways_meta[$m_gw]['weight'] ?? 1;
            $m_up = $gateways_meta[$m_gw]['up'] ? 'up' : 'down';
            $member_specs[] = "{$m_gw}:{$m_tier}:{$m_weight}:{$m_up}";
        }
        if (!empty($member_specs)) {
            $lines[] = "GWGROUP|{$gname}|" . implode(',', $member_specs);
        }
    }

    foreach ($active_rules as $rule) {
        $rname = str_replace('|', '_', trim((string)($rule['name'] ?? 'rule')));
        $stype = strtolower(trim((string)($rule['src_type'] ?? 'any')));
        $sval = str_replace('|', ',', trim((string)($rule['src_value'] ?? '')));
        if ($stype === 'ip') {
            $sval = e2guardian_expand_ip_spec($sval);
        } elseif ($stype === 'any') {
            $sval = '*';
        }

        $dtype = strtolower(trim((string)($rule['dst_type'] ?? 'any')));
        $dval = str_replace('|', ',', trim((string)($rule['dst_value'] ?? '')));
        if ($dtype === 'ip') {
            $dval = e2guardian_expand_ip_spec($dval);
        } elseif ($dtype === 'any') {
            $dval = '*';
        }

        $gw_target = str_replace('|', '', trim((string)($rule['gateway'] ?? 'default')));
        if ($gw_target === '') {
            $gw_target = 'default';
        }

        $lines[] = "RULE|{$stype}|{$sval}|{$dtype}|{$dval}|{$gw_target}|{$rname}";
    }

    file_put_contents($gw_file, implode("\n", $lines) . "\n", LOCK_EX);
}

function e2guardian_plugin_gateway($pluginparams) {
    global $config;
    $e2g_conf = $config['installedpackages']['e2guardian']['config'][0] ?? array();
    if (($e2g_conf['enable'] ?? '') != 'on' && ($e2g_conf['enable_dg'] ?? '') != 'on') {
        return;
    }
    if (empty($config['installedpackages']['e2guardiangateways']['config'])) {
        return;
    }
    e2guardian_write_gateway_rules_file();
    if (e2guardian_processes_running()) {
        mwexec_bg(KONTROL_ID_ENGINE_BINARY . " -g");
    }
}

/*
 * Kontrol-ID firewall rules configuration
 */

function e2g_generate_rules($type) {
    global $config;
    require_once(__DIR__ . '/kontrol_id.inc');
    $rules = kontrol_id_access_rules($type);
    $e2g_conf = $config['installedpackages']['e2guardian']['config'][0];

    // Do not install any firewall rules if Kontrol-ID is disabled
    if ($e2g_conf['enable'] != "on" && $e2g_conf['enable_dg'] != "on") {
        log_error("[Kontrol-ID] Installed but disabled. Not installing '{$type}' rules.");
        return;
    }

    // Proxy Interface(s)
    $proxy_ifaces_friendly = explode(",", $e2g_conf['interface']);
    $proxy_ifaces = array_map('convert_friendly_interface_to_real_interface_name', $proxy_ifaces_friendly);
    $proxy_iface_ips = array();
    foreach ($proxy_ifaces_friendly as $idx => $iface_friendly) {
        $iface_real = $proxy_ifaces[$idx];
        if (empty($iface_real)) {
            continue;
        }
        $iface_details = dg_get_real_interface_address($iface_friendly);
        if (!empty($iface_details[0])) {
            $proxy_iface_ips[$iface_real] = $iface_details[0];
        }
    }
    $default_redirect_ip = (!empty($proxy_iface_ips) ? reset($proxy_iface_ips) : '127.0.0.1');
    // Transparent Proxy Interface(s)
    if ($e2g_conf['transparent_proxy'] == "on") {
        if (! bp_in_array('lo0',$proxy_ifaces)) {
            $proxy_ifaces[] = 'lo0';
        }
                $transparent_ifaces = explode(",", $e2g_conf['transparent_active_interface']);
                $transparent_ifaces = array_map('trim', $transparent_ifaces);
                $transparent_ifaces = array_map('convert_friendly_interface_to_real_interface_name', $transparent_ifaces);
                // Trailing commas or empty interface slots break pf rule generation ("no rdr on  proto ...")
                // which disables the transparent NAT rules entirely.
                $transparent_ifaces = array_filter($transparent_ifaces);
    } else {
        $transparent_ifaces = array();
    }
        // SSL Intercept Interface(s)
        $ssl_intercept_enabled = e2g_ssl_intercept_is_enabled($e2g_conf);

    // Define proxy ports
    $port = ($e2g_conf['filterports'] ? $e2g_conf['filterports'] : 8080);
    $ssl_port = ($e2g_conf['ssl_proxy_port'] ? $e2g_conf['ssl_proxy_port'] : 8081);
    $pf_rule_ports_list = array_values(array_filter(
        preg_split('/[:,\s]+/', (string)$port),
        function($value) { return ctype_digit((string)$value); }
    ));
    if ($ssl_intercept_enabled) {
        $pf_rule_ports_list[] = (string)$ssl_port;
    }
    $icap_port = trim((string)($e2g_conf['icapport'] ?? ''));
    if (ctype_digit($icap_port) && (int)$icap_port > 0 && (int)$icap_port <= 65535) {
        $pf_rule_ports_list[] = $icap_port;
    }
    $pf_rule_ports_list = array_values(array_unique($pf_rule_ports_list));
    if (empty($pf_rule_ports_list)) {
        $pf_rule_ports_list[] = '8080';
    }
    $pf_rule_ports = count($pf_rule_ports_list) > 1 ?
        '{' . implode(',', $pf_rule_ports_list) . '}' : $pf_rule_ports_list[0];

        // Define NAT ports - 80 and 443 if SSL filtering is enabled
        $pf_nat_ports = ($ssl_intercept_enabled ? "{80,443}" : "80");
        $pf_transparent_rule_port = $pf_nat_ports;

    /*
     * When transparent proxy is enabled and we are doing NAT, use rdr pass to pass traffic
     * For PPPoE server, the $pppoe below is a pf macro, not a PHP variable, needs to be escaped.
     */
    switch($type) {
        case 'nat':
            // No NAT rules if transparent proxy is not enabled
            if ($e2g_conf['transparent_proxy'] != 'on') {
                break;
            }
            $rules .= "\n# Setup Kontrol-ID proxy redirect\n";
            /* Bypass Proxy for Private Address Destination - RFC1918 */
            if ($e2g_conf['private_subnet_proxy_off'] == 'on') {
                                foreach ($transparent_ifaces as $iface) {
                                        $rules .= "no rdr on $iface proto tcp from any to { 192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8 } port {$pf_transparent_rule_port}\n";
                                }
                /* Handle PPPOE case */
                if (($config['pppoe']['mode'] == "server" && $config['pppoe']['localip']) || (function_exists("is_pppoe_server_enabled") && is_pppoe_server_enabled())) {
                    $rules .= "no rdr on \$pppoe proto tcp from any to { 192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8 } port {$pf_nat_ports}\n";
                }
            }
                        /* Bypass Proxy for These Source IPs */
                        $defined_ip_proxy_off = e2g_normalize_bypass_entries($e2g_conf['defined_ip_proxy_off'], 'transparent source bypass list');
                        if (!empty($defined_ip_proxy_off)) {
                                $exempt_ip = implode(', ', $defined_ip_proxy_off);
                                foreach ($transparent_ifaces as $iface) {
                                        $rules .= "no rdr on $iface proto tcp from { $exempt_ip } to any port {$pf_transparent_rule_port}\n";
                                }
                                /* Handle PPPOE case */
                                if (($config['pppoe']['mode'] == "server" && $config['pppoe']['localip']) || (function_exists("is_pppoe_server_enabled") && is_pppoe_server_enabled())) {
                                        $rules .= "no rdr on \$pppoe proto tcp from { $exempt_ip } to any port {$pf_nat_ports}\n";
                                }
                        }
                        /* Bypass Proxy for These Destination IPs */
                        $defined_ip_proxy_off_dest = e2g_normalize_bypass_entries($e2g_conf['defined_ip_proxy_off_dest'], 'transparent destination bypass list');
                        if (!empty($defined_ip_proxy_off_dest)) {
                                $exempt_dest = implode(', ', $defined_ip_proxy_off_dest);
                                foreach ($transparent_ifaces as $iface) {
                                        $rules .= "no rdr on $iface proto tcp from any to { $exempt_dest } port {$pf_transparent_rule_port}\n";
                                }
                                /* Handle PPPOE case */
                                if (($config['pppoe']['mode'] == "server" && $config['pppoe']['localip']) || (function_exists("is_pppoe_server_enabled") && is_pppoe_server_enabled())) {
                                        $rules .= "no rdr on \$pppoe proto tcp from any to { $exempt_dest } port {$pf_nat_ports}\n";
                                }
                        }
                        /* Transparent Proxy Interface(s) */
                        foreach ($transparent_ifaces as $t_iface) {
                                $redirect_ip = !empty($proxy_iface_ips[$t_iface]) ? $proxy_iface_ips[$t_iface] : $default_redirect_ip;
                                $rules .= "rdr pass on $t_iface proto tcp from any to !($t_iface) port 80 -> {$redirect_ip} port {$port}\n";
                                if ($ssl_intercept_enabled) {
                                        $rules .= "rdr pass on $t_iface proto tcp from any to !($t_iface) port 443 -> {$redirect_ip} port {$ssl_port}\n";
                                }
                        }
            /*
             * Transparent Proxy Interface(s) - handle the PPPOE case
             * For PPPoE server, mpd uses a group of different _local_ interfaces
             * The rules below are needed so that the clients can be transparently proxied
             */
            if (($config['pppoe']['mode'] == "server" && $config['pppoe']['localip']) || (function_exists("is_pppoe_server_enabled") && is_pppoe_server_enabled())) {
                $rules .= "rdr pass on \$pppoe proto tcp from any to ! {$default_redirect_ip} port 80 -> {$default_redirect_ip} port {$port}\n";
                                if ($ssl_intercept_enabled) {
                                        $rules .= "rdr pass on \$pppoe proto tcp from any to ! {$default_redirect_ip} port 443 -> {$default_redirect_ip} port {$ssl_port}\n";
                                }
            }
            $rules .= "\n";
            break;
        case 'pfearly':
            /* QUIC carries HTTP/3 over UDP and cannot be inspected by the
             * current TCP/TLS gateway.  Block it only for transparent HTTPS
             * interception so standards-compliant clients fall back to TCP.
             * Preserve the same source/destination bypasses as the redirect
             * rules.  The pfearly package hook places this quick block before
             * user interface rules such as "Default allow LAN to any". */
            if ($e2g_conf['transparent_proxy'] == 'on' && $ssl_intercept_enabled &&
                ($e2g_conf['kontrol_id_block_quic'] ?? '') === 'on') {
                $quic_source_bypass = e2g_normalize_bypass_entries(
                    $e2g_conf['defined_ip_proxy_off'] ?? '',
                    'transparent QUIC source bypass list'
                );
                $quic_destination_bypass = e2g_normalize_bypass_entries(
                    $e2g_conf['defined_ip_proxy_off_dest'] ?? '',
                    'transparent QUIC destination bypass list'
                );
                if ($e2g_conf['private_subnet_proxy_off'] == 'on') {
                    $quic_destination_bypass = array_merge($quic_destination_bypass, array(
                        '192.168.0.0/16', '172.16.0.0/12', '10.0.0.0/8'
                    ));
                }
                $quic_source = 'any';
                $quic_destination = 'any';
                $rules .= "\n# Kontrol-ID: block HTTP/3/QUIC and force inspected TCP/TLS fallback\n";
                if (!empty($quic_source_bypass)) {
                    if (!is_alias('KID_QUIC_SRC_BYPASS')) {
                        log_error('[Kontrol-ID] QUIC source bypass alias is missing; skipping the QUIC block rule.');
                        break;
                    }
                    $quic_source = '! $KID_QUIC_SRC_BYPASS';
                }
                if (!empty($quic_destination_bypass)) {
                    if (!is_alias('KID_QUIC_DST_BYPASS')) {
                        log_error('[Kontrol-ID] QUIC destination bypass alias is missing; skipping the QUIC block rule.');
                        break;
                    }
                    $quic_destination = '! $KID_QUIC_DST_BYPASS';
                }
                foreach ($transparent_ifaces as $iface) {
                    $rules .= "block return in quick on {$iface} inet proto udp from {$quic_source} to {$quic_destination} port 443 label \"Kontrol-ID block HTTP3 QUIC\"\n";
                }
                if (($config['pppoe']['mode'] == 'server' && $config['pppoe']['localip']) ||
                    (function_exists('is_pppoe_server_enabled') && is_pppoe_server_enabled())) {
                    $rules .= "block return in quick on \$pppoe inet proto udp from {$quic_source} to {$quic_destination} port 443 label \"Kontrol-ID block HTTP3 QUIC\"\n";
                }
                $rules .= "\n";
            }
            break;
        case 'filter':
        case 'rule':
            /*
             * Outbound Gateway Policy Routing rules for Kontrol-ID
             * Match packets tagged with each gateway's TOS mark and route-to the corresponding gateway
             */
            $gw_rules_cfg = $config['installedpackages']['e2guardiangateways']['config'] ?? array();
            $has_active_gw_rules = false;
            if (is_array($gw_rules_cfg)) {
                foreach ($gw_rules_cfg as $gw_rule) {
                    if (is_array($gw_rule) && e2g_flag_is_enabled($gw_rule['enabled'] ?? '')) {
                        $has_active_gw_rules = true;
                        break;
                    }
                }
            }
            if ($has_active_gw_rules) {
                $gateways_meta = e2guardian_collect_gateway_metadata();
                if (!empty($gateways_meta)) {
                    $rules .= "# Setup Kontrol-ID outbound gateway policy routing\n";
                    foreach ($gateways_meta as $gw) {
                        $not_dest = !empty($gw['subnet_cidr']) ? $gw['subnet_cidr'] : "({$gw['real_if']}:network)";
                        $rules .= "pass out quick route-to ( {$gw['real_if']} {$gw['gw_ip']} ) inet proto tcp from {$gw['local_ip']} to ! {$not_dest} tos {$gw['tos_hex']} flags S/SA keep state\n";
                    }
                    $rules .= "\n";
                }
            }
            /*
             * Non-Transparent Proxy Interface(s)
             * Pass traffic to proxy ports on the proxy interface(s) when 'Allow Users on Interface' is enabled
             * XXX: Consider ACLs > Allowed Subnets
             */
            if ($e2g_conf['allow_interface'] == 'on') {
                if (!empty($e2g_conf['kid_mobile_port']) && !empty($e2g_conf['kid_mobile_interface'])) {
                    $mobile_if = convert_friendly_interface_to_real_interface_name($e2g_conf['kid_mobile_interface']);
                    $mobile_ip = $e2g_conf['kid_mobile_ip'] ?? '';
                    if (preg_match('/^[A-Za-z0-9_.]+$/D', (string)$mobile_if) && is_ipaddrv4($mobile_ip)) {
                        $mobile_port = (int)$e2g_conf['kid_mobile_port'];
                        $rules .= "pass in quick on {$mobile_if} inet proto tcp from ({$mobile_if}:network) to {$mobile_ip} port {$mobile_port} flags S/SA keep state\n";
                    }
                }
                foreach ($proxy_ifaces as $iface) {
                    //TODO verify bandwidth under group settings too
                    if (preg_match("/(\d+)/", $e2g_conf['inpipe'], $d1)){
                        $pipe = "dnpipe ( {$d1[1]}";
                        if (preg_match("/(\d+)/", $e2g_conf['outpipe'], $d2)){
                            $pipe .= ",{$d2[1]}";
                        }
                        $pipe .= ")";
                    }
                    $rules .= "# Setup Kontrol-ID pass rules for proxy\n";
                    $rules .= "pass in quick on $iface proto tcp from any to ($iface) port {$pf_rule_ports} flags S/SA keep state {$pipe}\n";
                    $rules .= "\n";
                }
                /* Handle PPPOE case */
                if ($config['pppoe']['mode'] == "server" && $config['pppoe']['localip']) {
                    $rules .= "pass in quick on \$pppoe proto tcp from any to {$config['pppoe']['localip']} port {$pf_rule_ports} flags S/SA keep state {$pipe}\n";
                }
            }
            break;
        default:
            break;
    }
    return $rules;
}

function e2guardian_enforce_kontrol_id_managed_config() {
    $kontrol_id = config_get_path('installedpackages/kontrolid/config/0', array());
    if (!is_array($kontrol_id) || ($kontrol_id['enable'] ?? '') !== 'on' ||
        ($kontrol_id['engine_integration'] ?? '') !== 'on' ||
        !file_exists('/usr/local/pkg/kontrol_id.inc')) {
        return false;
    }

    $before_general = config_get_path('installedpackages/e2guardian/config/0', array());
    $before_options = config_get_path('installedpackages/e2guardianconfig/config/0', array());
    require_once('/usr/local/pkg/kontrol_id.inc');
    if (!function_exists('kontrol_id_apply_standalone_engine')) {
        return false;
    }
    kontrol_id_apply_standalone_engine(true);
    $changed = ($before_general !== config_get_path('installedpackages/e2guardian/config/0', array()) ||
        $before_options !== config_get_path('installedpackages/e2guardianconfig/config/0', array()));
    if ($changed) {
        write_config('Kontrol-ID reapplied standalone gateway settings.');
    }
    return $changed;
}

function e2guardian_group_https_inspection_mode($filter_group) {
    if (!is_array($filter_group)) {
        return 'off';
    }

    $options = is_array($filter_group['group_options'] ?? null) ?
        $filter_group['group_options'] :
        preg_split('/\s*,\s*/', (string)($filter_group['group_options'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
    $options = array_values(array_filter(array_map('trim', $options), 'strlen'));

    /* Full inspection deliberately takes precedence when an upgraded system
     * already has both legacy flags selected. */
    if (in_array('sslmitm', $options, true)) {
        return 'full';
    }
    if (in_array('automitm', $options, true)) {
        return 'selective';
    }
    return 'off';
}

function e2guardian_has_full_https_inspection_group() {
    $filter_groups = config_get_path('installedpackages/e2guardiangroups/config', array());
    foreach (is_array($filter_groups) ? $filter_groups : array() as $filter_group) {
        if (e2guardian_group_https_inspection_mode($filter_group) === 'full') {
            return true;
        }
    }
    return false;
}

function e2guardian_retire_removed_features() {
    global $config;

    $changed = false;
    foreach (array('e2guardianphraseacl', 'e2guardianantivirusacl', 'e2guardianpicsacl') as $section) {
        if (isset($config['installedpackages'][$section])) {
            unset($config['installedpackages'][$section]);
            $changed = true;
        }
    }

    $filter_groups = config_get_path('installedpackages/e2guardiangroups/config', array());
    if (is_array($filter_groups)) {
        foreach ($filter_groups as $index => $filter_group) {
            if (!is_array($filter_group)) {
                continue;
            }
            $group_changed = false;
            if (array_key_exists('picsacl', $filter_group)) {
                unset($filter_group['picsacl']);
                $group_changed = true;
            }
            $options = is_array($filter_group['group_options'] ?? null) ?
                $filter_group['group_options'] :
                preg_split('/\s*,\s*/', (string)($filter_group['group_options'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
            $filtered_options = array_values(array_filter($options, function ($option) {
                return strcasecmp(trim((string)$option), 'enablepics') !== 0;
            }));
            if ($filtered_options !== array_values($options)) {
                $filter_group['group_options'] = implode(',', $filtered_options);
                $group_changed = true;
            }
            if ($group_changed) {
                config_set_path("installedpackages/e2guardiangroups/config/{$index}", $filter_group);
                $changed = true;
            }
        }
    }

    if ($changed) {
        write_config('Kontrol-ID removed retired antivirus, phrase filtering, and PICS settings.');
    }
    return $changed;
}

function sync_package_e2guardian($via_rpc = "no", $install_process = false) {
    global $config, $g, $savemsg, $e2g_sched_in_use;

    // A missing WebGUI CSRF field also occurs in CLI, cron and XMLRPC calls.
    // Use the platform's boot marker and always regenerate the runtime files.
    $boot_process = function_exists('is_platform_booting') && is_platform_booting() ? 'on' : null;
    e2g_log_info("[Kontrol-ID] - Save settings package call pr:" .
        (e2guardian_processes_running() ? '1' : '0') .
        " bp:" . (isset($boot_process) ? '1' : '0') . " rpc:" . $via_rpc);

    /* When Kontrol-ID owns the traffic chain, saving the Kontrol-ID page must
     * not silently re-enable transparent redirects or a second TLS MITM. */
    e2guardian_enforce_kontrol_id_managed_config();

    /* Neutralize stale settings as well as new installs so an imported or
     * XMLRPC-synchronized configuration cannot silently re-enable retired
     * antivirus, phrase filtering, or PICS features. */
    e2guardian_retire_removed_features();

    // assign xml arrays
    if (!is_array($config['installedpackages']['e2guardian'])) {
        $config['installedpackages']['e2guardian']['config'][0] = array(
            'interface' => 'lo0',
            'filterports' => '8080',
            'parentmode' => 'direct',
            'watchdog'   => 'on',
            'applyaction' => '-Q',
            'httpworkers' => '256',
            'daemon_options' => 'softrestart');
    }
    $e2guardian = $config['installedpackages']['e2guardian']['config'][0];
    if (!is_array($config['installedpackages']['e2guardianconfig'])) {
        $config['installedpackages']['e2guardianconfig']['config'][0] = array(
            'auth_plugin' => '',
            'scan_options' => 'scancleancache,createlistcachefiles,deletedownloadedtempfiles',
            'filtermode' => '1',
            'weightedphrasemode' => '0',
            'preservecase' => '0',
            'phrasefiltermode' => '0',
            'cron' => 'never');
    }
    $e2guardian_config= $config['installedpackages']['e2guardianconfig']['config'][0];
    if (!is_array($config['installedpackages']['e2guardianlog'])) {
        $config['installedpackages']['e2guardianlog']['config'][0] = array(
            'report_level' => '3',
            'report_language' => 'ukenglish',
            'block_template' => 'kontrol_dark',
            'report_options' => 'usecustombannedimage,nonstandarddelimiter',
            'logging_options' => 'logconnectionhandlingerrors',
            'loglevel' => '3',
            'logexceptionhits' => '2',
            'logfileformat' => '1',
            'logrotate' => 'on',
            'cronminute' => '0',
            'cronhour' => '0'
        );
    }
    $e2guardian_log = $config['installedpackages']['e2guardianlog']['config'][0];

    $e2guardian_config['weightedphrasemode'] = '0';
    $e2guardian_config['phrasefiltermode'] = '0';
    $e2guardian_config['content_scanners'] = '';
    $e2guardian_config['cron'] = 'never';
    $e2guardian_config['contentscannericapurl'] = '';
    config_set_path('installedpackages/e2guardianconfig/config/0', $e2guardian_config);

    $e2guardian_log['report_options'] = trim(preg_replace(
        '/(^|,)showweightedfound(?=,|$)/',
        '',
        (string)($e2guardian_log['report_options'] ?? '')
    ), ',');
    config_set_path('installedpackages/e2guardianlog/config/0', $e2guardian_log);
    if (is_array($config['installedpackages']['e2guardianlimits'])) {
        $e2guardian_limits = $config['installedpackages']['e2guardianlimits']['config'][0];
    }
    if (is_array($config['installedpackages']['e2guardianusers'])) {
        $e2guardian_users = $config['installedpackages']['e2guardianusers']['config'][0];
    }
    if (is_array($config['installedpackages']['e2guardianblacklist']['config'])) {
        $e2guardian_blacklist = $config['installedpackages']['e2guardianblacklist']['config'][0];
    }

    // daemon options
    $e2guardian_enabled = $e2guardian['enable_dg'];
    $filterport = ($e2guardian['filterports'] ? $e2guardian['filterports'] : "8080");
    $softrestart = (preg_match('/softrestart/', $e2guardian['daemon_options']) ? "on" : "off");
    $nodaemon = (preg_match('/nodaemon/', $e2guardian['daemon_options']) ? "yes" : "off");
    $httpworkers=($e2guardian['httpworkers'] ? $e2guardian['httpworkers'] : "100");
    $preforkchildren = ($e2guardian['preforkchildren']? $e2guardian['preforkchildren'] : "10");
    switch ($e2guardian['parentmode']) {
        case "remote":
            $proxyip = ($e2guardian['proxyip'] ? $e2guardian['proxyip'] : "127.0.0.1");
            $proxyport = ($e2guardian['proxyport'] ? $e2guardian['proxyport'] : "8888");
            break;
        case "direct":
            $proxyip = "";
                    $proxyport = "";
            break;
        case "local":
            $proxyip = "127.0.0.1";
            $proxyport = "8888";
            break;
    }
    $proxytimeout = ($e2guardian['proxytimeout'] ? $e2guardian['proxytimeout'] : "30");

    // general options
    $urlcachenumber = ($e2guardian_config['urlcachenumber'] ? $e2guardian_config['urlcachenumber'] : "1000");
    $urlcacheage = ($e2guardian_config['urlcacheage'] ? $e2guardian_config['urlcacheage'] : "900");
    $scancleancache = (preg_match('/scancleancache/', $e2guardian_config['scan_options']) ? "on" : "off");
    $hexdecodecontent = (preg_match('/hexdecodecontent/', $e2guardian_config['scan_options']) ? "on" : "off");
    $forcequicksearch = (preg_match('/forcequicksearch/', $e2guardian_config['scan_options']) ? "on" : "off");
    $reverseaddresslookups = (preg_match('/reverseaddresslookups/', $e2guardian_config['scan_options']) ? "on" : "off");
    $reverseclientiplookups = (preg_match('/reverseclientiplookups/', $e2guardian_config['scan_options']) ? "on" : "off");
    $logclienthostnames = (preg_match('/logclienthostnames/', $e2guardian_config['scan_options']) ? "on" : "off");
    $createlistcachefiles = (preg_match('/createlistcachefiles/', $e2guardian_config['scan_options']) ? "on" : "off");
    $prefercachedlists = (preg_match('/prefercachedlists/', $e2guardian_config['scan_options']) ? "on" : "off");
    $deletedownloadedtempfiles = (preg_match('/deletedownloadedtempfiles/', $e2guardian_config['scan_options']) ? "on" : "off");
    $weightedphrasemode = "0";
    $phrasefiltermode = "0";
    $preservecase = ($e2guardian_config['preservecase'] ? $e2guardian_config['preservecase'] : "0");
    $clamdscan = "off";
    $icapscan = "off";
    $contentscannertimeout = ($e2guardian_config['contentscannertimeout'] ? $e2guardian_config['contentscannertimeout'] : "60");
    $contentscanexceptions = ($e2guardian_config['contentscanexceptions'] ? "on" : "off");
    $recheckreplacedurls = (preg_match('/recheckreplacedurls/', $e2guardian_config['misc_options']) ? "on" : "off");
    $forwardedfor = (preg_match('/(^|\W)forwardedfor/', $e2guardian_config['misc_options']) ? "on" : "off");
    $recheckreplacedurls = (preg_match('/icapscan/', $e2guardian_config['misc_options']) ? "on" : "off");
        $usexforwardedfor = (preg_match('/usexforwardedfor/', $e2guardian_config['misc_options']) ? "on" : "off");
        if (isset($e2guardian_config['dstatinterval']) && is_numeric($e2guardian_config['dstatinterval'])) {
                $dstatinterval = (string)$e2guardian_config['dstatinterval'];
        } else {
                $dstatinterval = "300";
        }
    $authplugin = (preg_match('/usr/', $e2guardian_config['auth_plugin']) ? "authplugin = '" . $e2guardian_config['auth_plugin'] . "'" : "");
    if ($e2guardian_config['auth_plugin'] != "") {
        $auth_plugins = explode(",", $e2guardian_config['auth_plugin']);
        $authplugin = "";
        $auth_prefix = E2GUARDIAN_DIR . "/etc/e2guardian/authplugins/";
        foreach ($auth_plugins as $auth_selected) {
            if ($auth_selected != "none") {
                if ($auth_selected == "dnsauth.conf") {
                    $dns_conf = file_get_contents($auth_prefix.$auth_selected);
                    if (preg_match("/redirect_to_auth = .no/",$dns_conf)) {
                         $authplugin = "authplugin= '{$auth_prefix}{$auth_selected}'\n" . $authplugin;
                    } else {
                        $authplugin .= "authplugin= '{$auth_prefix}{$auth_selected}'\n";
                    }
                } else {
                    $authplugin .= "authplugin= '{$auth_prefix}{$auth_selected}'\n";
                }
            }
        }
    }

    $xforwardedforfilterip = "";
    if ($e2guardian_config['xforwardedforfilterip'] != "") {
        $xforwardip_list= preg_replace("/\s+/",",",base64_decode($e2guardian_config['xforwardedforfilterip']));
        if (preg_match("/\w+/",$xforwardip_list)) {
             $xforwardip_array= explode(",",$xforwardip_list);
            foreach ($xforwardip_array as $xforwardip) {
                $xforwardedforfilterip .= "xforwardedforfilterip = {$xforwardip}\n";
            }
        }
    }

    // limits
    // moved to groups
    //$maxuploadsize = ($e2guardian_limits['maxuploadsize'] ? $e2guardian_limits['maxuploadsize'] : "-1");
    $maxcontentfiltersize = ($e2guardian_limits['maxcontentfiltersize'] ? $e2guardian_limits['maxcontentfiltersize'] : "256");
    $maxcontentramcachescansize = ($e2guardian_limits['maxcontentramcachescansize'] ? $e2guardian_limits['maxcontentramcachescansize'] : "1000");
    $maxcontentfilecachescansize = ($e2guardian_limits['maxcontentfilecachescansize'] ? $e2guardian_limits['maxcontentfilecachescansize'] : "2000");
    $initialtrickledelay = ($e2guardian_limits['initialtrickledelay'] ? $e2guardian_limits['initialtrickledelay'] : "20");
    $trickledelay = ($e2guardian_limits['trickledelay'] ? $e2guardian_limits['trickledelay'] : "20");

    // report and log
    $reportlevel = ($e2guardian_log['report_level'] ? $e2guardian_log['report_level'] : "-1");
    if ($reportlevel == 1 || $reportlevel == 2) {
        if (is_URL($e2guardian_log['reportingcgi'])) {
            $accessdeniedaddress = "accessdeniedaddress = '" . $e2guardian_log['reportingcgi'] . "'";
            e2g_check_logdeniedcgi($e2guardian_log['logdeniedcgi']);
        } else {
            log_error("Kontrol-ID - {$e2guardian_log['reportingcgi']} is not a valid access-denied URL");
            file_notice("e2guardian",$error,"Kontrol-ID - ". $e2guardian_log['reportingcgi'] . " " . gettext("is not a valid access denied url"), "");
        }
    }
    $accessdenied = ($e2guardian_log['reportingcgi'] ? $e2guardian_log['report_level'] : "3");
    $reportlanguage = ($e2guardian_log['report_language'] ? $e2guardian_log['report_language'] : "ukenglish");
    $showweightedfound = "off";
    $usecustombannedflash = (preg_match('/usecustombannedflash/', $e2guardian_log['report_options']) ? "on" : "off");
    if (file_exists(E2GUARDIAN_DIR . '/share/e2guardian/blockedflash.swf')) {
        $custombannedflashfile = "custombannedflashfile = '" . E2GUARDIAN_DIR . "/share/e2guardian/blockedflash.swf'";
    }
    $usecustombannedimage = (preg_match('/usecustombannedimage/', $e2guardian_log['report_options'])? "on" : "off");
    $nonstandarddelimiter = (preg_match('/nonstandarddelimiter/', $e2guardian_log['report_options'])? "on" : "off");

    $logchildprocesshandling = (preg_match('/logchildprocesshandling/', $e2guardian_log['logging_options']) ? "on" : "off");
    $logconnectionhandlingerrors = (preg_match('/logconnectionhandlingerrors/', $e2guardian_log['logging_options']) ? "on" : "off");
    $nologger = (preg_match('/nologger/', $e2guardian_log['logging_options']) ? "on" : "off");
    $logadblocks = (preg_match('/logadblocks/', $e2guardian_log['logging_options']) ? "on" : "off");
    $anonymizelogs = (preg_match('/anonymizelogs/', $e2guardian_log['logging_options']) ? "on" : "off");
    $logsslerrors = (preg_match('/logsslerrors/', $e2guardian_log['logging_options']) ? "on" : "off");
    $loglevel = ($e2guardian_log['loglevel'] ? $e2guardian_log['loglevel'] : "2");
    $logexceptionhits = ($e2guardian_log['logexceptionhits'] ? $e2guardian_log['logexceptionhits'] : "2");
    $logfileformat = ($e2guardian_log['logfileformat'] ? $e2guardian_log['logfileformat'] : "1");
    $logrotate = ($e2guardian_log['logrotate']  ? "on" : "off");
    $cronminute = ($e2guardian_log['cronminute'] ? $e2guardian_log['cronminute'] : "0");
    $cronhour = ($e2guardian_log['cronhour']  ? $e2guardian_log['cronhour'] : "0");
    $logfilecount = ($e2guardian_log['logcount'] ? $e2guardian_log['logcount'] : "30");


    // check files
    #create sample files
        $files = array(
                "/e2guardianf1.conf",
                "/lists/authplugins/filtergroupslist",
                "/lists/authplugins/exceptionuserlist",
                "/lists/authplugins/banneduserlist",
                "/lists/bannedphraselist",
                "/lists/exceptionphraselist",
                "/lists/weightedphraselist",
                "/lists/exceptionsitelist",
                "/lists/bannedsitelist",
                "/lists/bannedsitewithbypasslist",
                "/lists/greysitelist",
                "/lists/logsitelist",
                "/lists/bannedregexpurllist",
                "/lists/sslsiteregexplist",
                "/lists/bannedurllist",
                "/lists/exceptionregexpurllist",
                "/lists/exceptionurllist",
                "/lists/greyurllist",
                "/lists/logregexpurllist",
                "/lists/logurllist",
                "/lists/urlregexplist",
                "/lists/exceptionfilesitelist",
                "/lists/exceptionfileurllist",
                "/lists/searchregexplist",
                "/lists/bannedsearchlist",
                "/lists/contentregexplist",
                "/lists/exceptionextensionlist",
                "/lists/bannedextensionlist",
                "/lists/exceptionmimetypelist",
                "/lists/bannedmimetypelist",
                "/lists/headerregexplist",
        "/lists/addheaderregexplist",
                "/lists/bannedregexpheaderlist",
        "/lists/exceptionregexpheaderlist",
        "/lists/exceptionregexpuseragentlist",
                "/lists/authexceptionsitelist",
                "/lists/authexceptionurllist",
                "/lists/authexceptioniplist",
                "/lists/authexceptionsiteiplist",
                "/lists/authplugins/ipgroups",
                "/lists/authplugins/portgroups",
                "/lists/browser",
                "/lists/authplugins/defaultusermap",
                "/lists/authplugins/ipmap",
                "/lists/nomitm",
                "/lists/authplugins/portmap",
                "/lists/contentscanners/exceptionvirusextensionlist",
                "/lists/contentscanners/exceptionvirusmimetypelist",
                "/lists/contentscanners/exceptionvirussitelist",
                "/lists/contentscanners/exceptionvirusurllist",
                "/lists/exceptioniplist");

        $e2guardian_dir = E2GUARDIAN_DIR . "/etc/e2guardian";

        // Ensure all required directory structures exist
        $required_dirs = array(
                $e2guardian_dir,
                $e2guardian_dir . '/downloadmanagers',
                $e2guardian_dir . '/authplugins',
                $e2guardian_dir . '/contentscanners',
                $e2guardian_dir . '/lists',
                $e2guardian_dir . '/lists/authplugins',
                $e2guardian_dir . '/lists/contentscanners',
                $e2guardian_dir . '/lists/downloadmanagers',
                $e2guardian_dir . '/lists/bannedrooms'
        );
        foreach ($required_dirs as $rdir) {
                if (!is_dir($rdir)) {
                        @mkdir($rdir, 0755, true);
                }
        }

        if (file_exists(KONTROL_ID_ENGINE_BINARY)) {
                @chmod(KONTROL_ID_ENGINE_BINARY, 0755);
        }

        $rc_script = E2GUARDIAN_RCDIR . '/e2guardian.sh';
        if (!KONTROL_ID_POLICY_MODE && file_exists(E2GUARDIAN_PKGDIR . '/e2guardian_rc.template')) {
                @copy(E2GUARDIAN_PKGDIR . '/e2guardian_rc.template', $rc_script);
                @chmod($rc_script, 0755);
        }

        $authplugins_dir = $e2guardian_dir . '/lists/authplugins';
        if (!is_dir($authplugins_dir)) {
                @mkdir($authplugins_dir, 0755, true);
        }

        $legacy_auth_maps = array(
                '/lists/filtergroupslist' => '/lists/authplugins/filtergroupslist',
                '/lists/defaultusermap' => '/lists/authplugins/defaultusermap',
                '/lists/ipmap' => '/lists/authplugins/ipmap',
                '/lists/portmap' => '/lists/authplugins/portmap'
        );
        foreach ($legacy_auth_maps as $legacy_path => $modern_path) {
                $legacy_file = $e2guardian_dir . $legacy_path;
                $modern_file = $e2guardian_dir . $modern_path;
                if (file_exists($legacy_file) && !file_exists($modern_file)) {
                        @mkdir(dirname($modern_file), 0755, true);
                        @rename($legacy_file, $modern_file);
                }

                $legacy_sample = $legacy_file . '.sample';
                $modern_sample = $modern_file . '.sample';
                if (file_exists($legacy_sample) && !file_exists($modern_sample)) {
                        @mkdir(dirname($modern_sample), 0755, true);
                        @rename($legacy_sample, $modern_sample);
                }
        }

    if (file_exists("{$e2guardian_dir}/lists/bannedsitelistwithbypass")) {
        rename("{$e2guardian_dir}/lists/bannedsitelistwithbypass", "{$e2guardian_dir}/lists/bannedsitewithbypasslist");
        unlink_if_exists("{$e2guardian_dir}/lists/bannedsitewithbypasslist.sample");
        }

        foreach ($files as $file) {
                if (!file_exists($e2guardian_dir . $file.'.sample') && file_exists($e2guardian_dir . $file)) {
                        $new_file = "";
                        $install_file = @file($e2guardian_dir . $file);
                        if (is_array($install_file)) {
                                foreach ($install_file as $line) {
                                        if (!preg_match("/Include/", $line)) {
                                                $new_file .= $line;
                                        }
                                }
                                file_put_contents($e2guardian_dir . $file.'.sample', $new_file, LOCK_EX);
                        }
                }
        }

        $list_samples = array(
                '/lists/authexceptionsitelist',
                '/lists/authexceptionurllist',
                '/lists/authexceptioniplist',
                '/lists/authexceptionsiteiplist',
                '/lists/authplugins/portgroups'
        );
        foreach ($list_samples as $list_sample) {
                $sample_path = $e2guardian_dir . $list_sample . '.sample';
                $target_path = $e2guardian_dir . $list_sample;
                e2g_copy_sample_if_needed(
                        $sample_path,
                        $target_path,
                        array('compare_hash' => true)
                );
        }

        // Restore the engine's browser defaults if this required pre-auth
        // list is missing, while retaining any administrator customizations.
        e2g_copy_sample_if_needed(
                $e2guardian_dir . '/lists/browserregexplist.sample',
                $e2guardian_dir . '/lists/browserregexplist'
        );

        $load_samples = 0;

    #ssl men-in-the-middle feature
    $dirs = array(KONTROL_ID_LOGDIR, "/etc/ssl/demoCA", "/etc/ssl/demoCA/private", "/etc/ssl/demoCA/crl", "/etc/ssl/demoCA/certs", $e2guardian_dir . "/ssl/generatedcerts", $e2guardian_dir . "/ssl/generatedlinks");
    foreach ($dirs as $dir) {
        if (!is_dir($dir)) {
            mkdir ($dir, 0755, true);
        }
    }
    kontrol_id_migrate_log_files();

        $enablessl = (e2g_ssl_intercept_is_enabled($e2guardian) ? "on" : "off");
    $ca_cert = e2g_extract_certmanager_item(lookup_ca($e2guardian["dca"]));
    if ($ca_cert !== false) {
        if (base64_decode($ca_cert['prv'])) {
            file_put_contents("/etc/ssl/demoCA/private/cakey.pem", base64_decode($ca_cert['prv']));
            $ca_pk = "caprivatekeypath = '/etc/ssl/demoCA/private/cakey.pem'";
        }
        if (base64_decode($ca_cert['crt'])) {
            $cert_hash = array();
            file_put_contents("/etc/ssl/demoCA/cacert.pem", base64_decode($ca_cert['crt']));
            exec("/usr/bin/openssl x509 -hash -noout -in /etc/ssl/demoCA/cacert.pem", $cert_hash);
            file_put_contents(E2GUARDIAN_CERTSDIR . "/" . $cert_hash[0] . ".0", base64_decode($ca_cert['crt']));
            $ca_pem = "cacertificatepath = '/etc/ssl/demoCA/cacert.pem'";
            $generatedcertpath= "generatedcertpath = '" . $e2guardian_dir . "/ssl/generatedcerts'";
        }
        $certprivatekeypath='/etc/ssl/demoCA/private/serverkey.pem';
        if (! file_exists($certprivatekeypath)) {
            system("openssl genrsa 4096 > $certprivatekeypath");
        }
        $cert_key = "certprivatekeypath = '{$certprivatekeypath}' ";
        /*
        $svr_cert = e2g_extract_certmanager_item(lookup_cert($e2guardian_config["dcert"]));
        if ($svr_cert !== false) {
            if (base64_decode($svr_cert['prv'])) {
                file_put_contents("/etc/ssl/demoCA/private/serverkey.pem", base64_decode($svr_cert['prv']) . base64_decode($svr_cert['crt']));
                $cert_key = "certprivatekeypath = '/etc/ssl/demoCA/private/serverkey.pem' ";
            }
        }
        */
    }

    //contentscanners preg_replace patterns
    $match[0] = "/(conf)/";
    $match[1] = "/(\/usr.local)/";
    $match[2] = "/,/";
    $replace[0] = "$1'";
    $replace[1] = "contentscanner = '" . E2GUARDIAN_DIR;
    $replace[2] = "\n";

    $contentscanners = "";

    //includes preg_replace patterns
    $match[0] = "/(.)$/";
    $match[1] = "/\/usr.local/";
    $match[2] = "/,/";
    $replace[0] = "$1>\n";
    $replace[1] = "\n.Include<" . E2GUARDIAN_DIR;
    $replace[2] = ">";

    $acl_schedule = array();
    $e2g_sched_in_use = array();
    $count = 0;

    //site ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardiansiteacl']['config'])) {
        $config['installedpackages']['e2guardiansiteacl']['config'][0] = array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default Site access list setup',
            'exceptionsite_enabled' => "on",
            'bannedsite_enabled' => "on",
            'greysite_enabled' => "on",
            'urlsite_enabled' => "on");
    }

    //Blacklist
    if (!is_array($config['installedpackages']['e2guardianblacklist']['config'])) {
        $config['installedpackages']['e2guardianblacklist']['config'][0] = array(
            'liston' => 'both',
            'cron' => '02days',
            'url' => "http://pkg.kontrol.com.br:8081/blacklist/blacklist.tar.gz",
             'enable_custom_script' => "",
            'update_script' => "");
    } else if (isset($config['installedpackages']['e2guardianblacklist']['config'][0]['url'])) {
        $cur_url = $config['installedpackages']['e2guardianblacklist']['config'][0]['url'];
        if (strpos($cur_url, 'pkg.konntrol.com.br') !== false) {
            $config['installedpackages']['e2guardianblacklist']['config'][0]['url'] = str_replace('pkg.konntrol.com.br', 'pkg.kontrol.com.br', $cur_url);
        }
    }

    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardiansiteacl']['config'] as $e2guardian_site) {
        //chech schedule
        e2g_check_sched($e2guardian_site['aclschedule']);

        //exceptionsitelist
        $aclschedule[$e2guardian_site['name']]['exceptionsite'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['exception_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionsitelist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['exception_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionsitelist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/exception_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionsitelist.sample')));
            $load_samples++;
        }
        $includes = preg_replace($match, $replace, $e2guardian_site['exception_includes']);
        file_put_contents($e2guardian_dir . "/lists/exceptionsitelist." . $e2guardian_site['name'], ($e2guardian_site['exceptionsite_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['exception_sitelist']) . $includes : ""), LOCK_EX);

        //exceptionfilesitelist
        $aclschedule[$e2guardian_site['name']]['exceptionfilesite'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['exceptionfile_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionfilesitelist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['exceptionfile_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionfilesitelist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/exceptionfile_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionfilesitelist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionfilesitelist." . $e2guardian_site['name'], ($e2guardian_site['exceptionsite_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['exceptionfile_sitelist']) : ""), LOCK_EX);

        //bannedsitelist
        $aclschedule[$e2guardian_site['name']]['bannedsite'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['banned_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/bannedsitelist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['banned_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsitelist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/banned_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsitelist.sample')));
            $load_samples++;
        }
        //bannedsitelistwithbypass
        $aclschedule[$e2guardian_site['name']]['bannedsitewithbypass'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['banned_sitelist_withbypass'] == "" && file_exists($e2guardian_dir . '/lists/bannedsitewithbypasslist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['banned_sitelist_withbypass'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsitewithbypasslist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/banned_sitelist_withbypass",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsitewithbypasslist.sample')));
            $load_samples++;
        }
        $includes = preg_replace($match, $replace, $e2guardian_site['banned_includes']);
        file_put_contents($e2guardian_dir . "/lists/bannedsitelist." . $e2guardian_site['name'], ($e2guardian_site['bannedsite_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['banned_sitelist']) . $includes : ""), LOCK_EX);

        //greysitelist
        $aclschedule[$e2guardian_site['name']]['greysite'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['grey_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/greysitelist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['grey_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/greysitelist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/grey_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/greysitelist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/greysitelist." . $e2guardian_site['name'], ($e2guardian_site['greysite_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['grey_sitelist']) : ""), LOCK_EX);

        //sslregex_sitelist
        $aclschedule[$e2guardian_site['name']]['sslsiteregexp'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['sslregex_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/sslsiteregexplist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['sslregex_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/sslsiteregexplist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/sslregex_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/sslsiteregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/sslsiteregexplist." . $e2guardian_site['name'], ($e2guardian_site['sslregex_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['sslregex_sitelist']) : ""), LOCK_EX);

        //logsitelist
        $aclschedule[$e2guardian_site['name']]['logsite'] = $e2guardian_site['aclschedule'];
        if ($e2guardian_site['log_sitelist'] == "" && file_exists($e2guardian_dir . '/lists/logsitelist.sample')) {
            //$config['installedpackages']['e2guardiansiteacl']['config'][$count]['log_sitelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/logsitelist.sample'));
            config_set_path("installedpackages/e2guardiansiteacl/config/$count/log_sitelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/logsitelist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/logsitelist." . $e2guardian_site['name'], ($e2guardian_site['urlsite_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansiteacl']['config'][$count]['log_sitelist']) : ""), LOCK_EX);
        $count++;
    }

        $standard_auth_plugins = array(
                'ip' => "plugname = 'ip'\nstory_function = 'auth_ip'\n",
                'port' => "plugname = 'port'\nstory_function = 'auth_port'\n",
                'dnsauth' => "plugname = 'dnsauth'\nredirect_to_auth = 'yes'\n",
                'ident' => "plugname = 'ident'\nstory_function = 'auth_ident'\n",
                'proxy-basic' => "plugname = 'proxy-basic'\nstory_function = 'auth_proxy_basic'\n",
                'proxy-digest' => "plugname = 'proxy-digest'\nstory_function = 'auth_proxy_digest'\n",
                'proxy-header' => "plugname = 'proxy-header'\nstory_function = 'auth_proxy_header'\n",
                'proxy-ntlm' => "plugname = 'proxy-ntlm'\nstory_function = 'auth_proxy_ntlm'\n"
        );
        foreach ($standard_auth_plugins as $pname => $pdefault) {
                $sample_path = $e2guardian_dir . '/authplugins/' . $pname . '.conf.sample';
                $target_path = $e2guardian_dir . '/authplugins/' . $pname . '.conf';
                $req = ($pname === 'dnsauth') ? array('plugname') : array('story_function');
                if (file_exists($sample_path)) {
                        e2g_copy_sample_if_needed(
                                $sample_path,
                                $target_path,
                                array(
                                        'require_strings' => $req,
                                        'log_prefix' => '[Kontrol-ID auth plugin]'
                                )
                        );
                } elseif (!file_exists($target_path)) {
                        @file_put_contents($target_path, $pdefault, LOCK_EX);
                } elseif ($pname !== 'dnsauth') {
                        $target_contents = @file_get_contents($target_path);
                        if ($target_contents !== false && strpos($target_contents, 'story_function') === false) {
                                @copy($target_path, $target_path . '.pre54');
                                @file_put_contents($target_path, $pdefault, LOCK_EX);
                        }
                }
        }

        $story_samples = array('common.story', 'preauth.story', 'site.story');
        foreach ($story_samples as $story_file) {
                $sample_path = $e2guardian_dir . '/' . $story_file . '.sample';
                $target_path = $e2guardian_dir . '/' . $story_file;
                $default_template = E2GUARDIAN_PKGDIR . '/' . $story_file . '.default';
                if ($story_file === 'preauth.story' && file_exists($default_template)) {
                        // The standalone engine starts each request with Auto
                        // MITM off. Use the port's browser-aware initialization.
                        e2g_copy_sample_if_needed(
                                $default_template,
                                $target_path,
                                array('compare_hash' => true, 'log_prefix' => '[Kontrol-ID story]')
                        );
                        continue;
                }
                if (!file_exists($target_path)) {
                        if (file_exists($sample_path)) {
                                e2g_copy_sample_if_needed(
                                        $sample_path,
                                        $target_path,
                                        array(
                                                'compare_hash' => true,
                                                'log_prefix' => '[Kontrol-ID story]'
                                        )
                                );
                        } elseif (file_exists($default_template)) {
                                @copy($default_template, $target_path);
                        } elseif (file_exists($target_path . '.pre54')) {
                                @copy($target_path . '.pre54', $target_path);
                        }
                } elseif (file_exists($sample_path)) {
                        e2g_copy_sample_if_needed(
                                $sample_path,
                                $target_path,
                                array(
                                        'compare_hash' => true,
                                        'log_prefix' => '[Kontrol-ID story]'
                                )
                        );
                }
        }

        $download_manager_sample = $e2guardian_dir . '/downloadmanagers/default.conf.sample';
        $download_manager_target = $e2guardian_dir . '/downloadmanagers/default.conf';
        $download_manager_default = E2GUARDIAN_PKGDIR . '/default.conf.default';
        if (!file_exists($download_manager_target)) {
                if (file_exists($download_manager_sample)) {
                        e2g_copy_sample_if_needed(
                                $download_manager_sample,
                                $download_manager_target,
                                array('log_prefix' => '[Kontrol-ID download manager]')
                        );
                } elseif (file_exists($download_manager_default)) {
                        @copy($download_manager_default, $download_manager_target);
                } else {
                        $default_dm_cfg = "# The default download manager.\nplugname = 'default'\n";
                        @file_put_contents($download_manager_target, $default_dm_cfg, LOCK_EX);
                }
        }

    //URL ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardianurlacl']['config'])) {
        config_set_path("installedpackages/e2guardianurlacl/config/0", array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default Url access list setup',
            'bannedurl_enabled' => "on",
            'exceptionurl_enabled' => "on",
            'contenturl_enabled' => "on",
            'greyurl_enabled' => "on"));
    }
    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardianurlacl']['config'] as $e2guardian_url) {
        //chech schedule
        e2g_check_sched($e2guardian_url['aclschedule']);

        //bannedurllist
        $aclschedule[$e2guardian_url['name']]['bannedurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['banned_urllist'] == "" && file_exists($e2guardian_dir . '/lists/bannedurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['banned_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/banned_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedurllist.sample')));
            $load_samples++;
        }
        $includes = preg_replace($match, $replace, $e2guardian_url['banned_includes']);
        file_put_contents($e2guardian_dir . "/lists/bannedurllist." . $e2guardian_url['name'], ($e2guardian_url['bannedurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['banned_urllist']) . $includes : ""), LOCK_EX);

        //bannedregexpurllist
        $aclschedule[$e2guardian_url['name']]['bannedregexpurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['bannedregexp_urllist'] == "" && file_exists($e2guardian_dir . '/lists/bannedregexpurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['bannedregexp_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedregexpurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/bannedregexp_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedregexpurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/bannedregexpurllist." . $e2guardian_url['name'], ($e2guardian_url['bannedurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['bannedregexp_urllist']) : ""), LOCK_EX);

        //greyurllist
        $aclschedule[$e2guardian_url['name']]['greyurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['grey_urllist'] == "" && file_exists($e2guardian_dir . '/lists/greyurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['grey_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/greyurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/grey_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/greyurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/greyurllist." . $e2guardian_url['name'], ($e2guardian_url['greyurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['grey_urllist']) : ""), LOCK_EX);

        //exceptionfileurllist
        $aclschedule[$e2guardian_url['name']]['exceptionfileurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['exceptionfile_urllist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionfileurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['exceptionfile_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionfileurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/exceptionfile_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionfileurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionfileurllist." . $e2guardian_url['name'], ($e2guardian_url['exceptionurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['exceptionfile_urllist']) : ""), LOCK_EX);

        //exceptionregexpurllist
        $aclschedule[$e2guardian_url['name']]['exceptionregexpurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['exceptionregexp_urllist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionregexpurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['exceptionregexp_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/exceptionregexp_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionregexpurllist." . $e2guardian_url['name'], ($e2guardian_url['exceptionurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['exceptionregexp_urllist']) : ""), LOCK_EX);

        //exceptionurllist
        $aclschedule[$e2guardian_url['name']]['exceptionurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['exception_urllist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['exception_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/exception_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionurllist.sample')));
            $load_samples++;
        }
        $includes = preg_replace($match, $replace, $e2guardian_url['exception_includes']);
        file_put_contents($e2guardian_dir . "/lists/exceptionurllist." . $e2guardian_url['name'], ($e2guardian_url['exceptionurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['exception_urllist']) . $includes : ""), LOCK_EX);

        //urlregexplist
        $aclschedule[$e2guardian_url['name']]['urlregexp'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['modify_urllist'] == "" && file_exists($e2guardian_dir . '/lists/urlregexplist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['modify_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/urlregexplist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/modify_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/urlregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/urlregexplist." . $e2guardian_url['name'], ($e2guardian_url['contenturl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['modify_urllist']) : ""), LOCK_EX);

        //logurllist
        $aclschedule[$e2guardian_url['name']]['logurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['log_urllist'] == "" && file_exists($e2guardian_dir . '/lists/logurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['log_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/logurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/log_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/logurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/logurllist." . $e2guardian_url['name'], ($e2guardian_url['logurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['log_urllist']) : ""), LOCK_EX);

        //logregexpurllist
        $aclschedule[$e2guardian_url['name']]['logregexpurl'] = $e2guardian_url['aclschedule'];
        if ($e2guardian_url['logregexp_urllist'] == "" && file_exists($e2guardian_dir . '/lists/logregexpurllist.sample')) {
            //$config['installedpackages']['e2guardianurlacl']['config'][$count]['logregexp_urllist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/logregexpurllist.sample'));
            config_set_path("installedpackages/e2guardianurlacl/config/$count/logregexp_urllist",base64_encode(file_get_contents($e2guardian_dir . '/lists/logregexpurllist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/logregexpurllist." . $e2guardian_url['name'], ($e2guardian_url['logurl_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianurlacl']['config'][$count]['logregexp_urllist']) : ""), LOCK_EX);
        $count++;
    }

    //Search ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardiansearchacl']['config'])) {
        config_set_path("installedpackages/e2guardiansearchacl/config/0",array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default search engine list setup'));
    }
    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardiansearchacl']['config'] as $e2guardian_search) {
        //chech schedule
        e2g_check_sched($e2guardian_search['aclschedule']);

        //searchengineregexp
        $aclschedule[$e2guardian_search['name']]['searchlistregexp'] = $e2guardian_search['aclschedule'];
        if ($e2guardian_search['searchlistregexp'] == "" && file_exists($e2guardian_dir . '/lists/searchregexplist.sample')) {
            //$config['installedpackages']['e2guardiansearchacl']['config'][$count]['searchlistregexp'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/searchregexplist.sample'));
            config_set_path("installedpackages/e2guardiansearchacl/config/$count/searchlistregexp",base64_encode(file_get_contents($e2guardian_dir . '/lists/searchregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/searchlistregexplist." . $e2guardian_search['name'], ($e2guardian_search['regexp_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansearchacl']['config'][$count]['searchlistregexp']) : ""), LOCK_EX);

        //overidesearchlist
        $aclschedule[$e2guardian_search['name']]['searchlistoveride'] = $e2guardian_search['aclschedule'];
        file_put_contents($e2guardian_dir . "/lists/searchlistoveridelist." . $e2guardian_search['name'], ($e2guardian_search['banned_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansearchacl']['config'][$count]['searchlistoveride']) : ""), LOCK_EX);

        //bannedsearchlist
        $aclschedule[$e2guardian_search['name']]['searchlistbanned'] = $e2guardian_search['aclschedule'];
        if ($e2guardian_search['searchlistbanned'] == "" && file_exists($e2guardian_dir . '/lists/bannedsearchlist.sample')) {
            //$config['installedpackages']['e2guardiansearchacl']['config'][$count]['searchlistbanned'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsearchlist.sample'));
            config_set_path("installedpackages/e2guardiansearchacl/config/$count/searchlistbanned", base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedsearchlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/searchlistbannedlist." . $e2guardian_search['name'], ($e2guardian_search['banned_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiansearchacl']['config'][$count]['searchlistbanned']) : ""), LOCK_EX);

        $count++;
        }

    //File ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardianfileacl']['config'])) {
        config_set_path("installedpackages/e2guardianfileacl/config/0",array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default file access list setup',
            'exception_enabled' => "on",
            'banned_enabled' => "on"));
    }
    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardianfileacl']['config'] as $e2guardian_file) {
        //chech schedule
        e2g_check_sched($e2guardian_file['aclschedule']);

        //exceptionextensionlist
        $aclschedule[$e2guardian_file['name']]['exceptionextension'] = $e2guardian_file['aclschedule'];
        if ($e2guardian_file['exception_extensionlist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionextensionlist.sample')) {
            //$config['installedpackages']['e2guardianfileacl']['config'][$count]['exception_extensionlist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionextensionlist.sample'));
            config_set_path("installedpackages/e2guardianfileacl/config/$count/exception_extensionlist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionextensionlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionextensionlist." . $e2guardian_file['name'], ($e2guardian_file['exception_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianfileacl']['config'][$count]['exception_extensionlist']) : ""), LOCK_EX);

        //exceptionmimetypelist
        $aclschedule[$e2guardian_file['name']]['exceptionmimetype'] = $e2guardian_file['aclschedule'];
        if ($e2guardian_file['exception_mimetypelist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionmimetypelist.sample')) {
            //$config['installedpackages']['e2guardianfileacl']['config'][$count]['exception_mimetypelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionmimetypelist.sample'));
            config_set_path("installedpackages/e2guardianfileacl/config/$count/exception_mimetypelist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionmimetypelist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionmimetypelist." . $e2guardian_file['name'], ($e2guardian_file['exception_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianfileacl']['config'][$count]['exception_mimetypelist']) : ""), LOCK_EX);

        //bannedextensionlist
        $aclschedule[$e2guardian_file['name']]['bannedextension'] = $e2guardian_file['aclschedule'];
        if ($e2guardian_file['banned_extensionlist'] == "" && file_exists($e2guardian_dir . '/lists/bannedextensionlist.sample')) {
            //$config['installedpackages']['e2guardianfileacl']['config'][$count]['banned_extensionlist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedextensionlist.sample'));
            config_set_path("installedpackages/e2guardianfileacl/config/$count/banned_extensionlist",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedextensionlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/bannedextensionlist." . $e2guardian_file['name'], ($e2guardian_file['banned_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianfileacl']['config'][$count]['banned_extensionlist']) : ""), LOCK_EX);

        //bannedmimetypelist
        $aclschedule[$e2guardian_file['name']]['bannedmimetype'] = $e2guardian_file['aclschedule'];
        if ($e2guardian_file['banned_mimetypelist'] == "" && file_exists($e2guardian_dir . '/lists/bannedmimetypelist.sample')) {
            //$config['installedpackages']['e2guardianfileacl']['config'][$count]['banned_mimetypelist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedmimetypelist.sample'));
            config_set_path("installedpackages/e2guardianfileacl/config/$count/banned_mimetypelist", base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedmimetypelist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/bannedmimetypelist." . $e2guardian_file['name'], ($e2guardian_file['banned_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianfileacl']['config'][$count]['banned_mimetypelist']) : ""), LOCK_EX);
        $count++;
    }

    //header ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardianheaderacl']['config'])) {
        config_set_path("installedpackages/e2guardianheaderacl/config/0",array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default header access list setup'));
    }
    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardianheaderacl']['config'] as $e2guardian_header) {
        //chech schedule
        e2g_check_sched($e2guardian_header['aclschedule']);

        //exceptionregexphedaer
        $aclschedule[$e2guardian_header['name']]['exceptionregexpheader'] = $e2guardian_header['aclschedule'];
        if ($e2guardian_header['exception_regexpheaderlist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionregexpheaderlist.sample')) {
            //$config['installedpackages']['e2guardianheaderacl']['config'][$count]['exception_regexpheaderlist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpheaderlist.sample'));
            config_set_path("installedpackages/e2guardianheaderacl/config/$count/exception_regexpheaderlist", base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpheaderlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionregexpheaderlist." . $e2guardian_header['name'], ($e2guardian_header['exception_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianheaderacl']['config'][$count]['exception_regexpheaderlist']) : ""), LOCK_EX);

        //exceptionregexpuseragent
        $aclschedule[$e2guardian_header['name']]['exceptionregexpuseragent'] = $e2guardian_header['aclschedule'];
        if ($e2guardian_header['exception_regexpuseragentlist'] == "" && file_exists($e2guardian_dir . '/lists/exceptionregexpuseragentlist.sample')) {
            //$config['installedpackages']['e2guardianheaderacl']['config'][$count]['exception_regexpuseragentlist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpuseragentlist.sample'));
            config_set_path("installedpackages/e2guardianheaderacl/config/$count/exception_regexpuseragentlist",base64_encode(file_get_contents($e2guardian_dir . '/lists/exceptionregexpuseragentlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/exceptionregexpuseragentlist." . $e2guardian_header['name'], ($e2guardian_header['exception_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianheaderacl']['config'][$count]['exception_regexpuseragentlist']) : ""), LOCK_EX);

        //headerregexplist
        $aclschedule[$e2guardian_header['name']]['headerregexp'] = $e2guardian_header['aclschedule'];
        if ($e2guardian_header['header_regexplist'] == "" && file_exists($e2guardian_dir . '/lists/headerregexplist.sample')) {
            //$config['installedpackages']['e2guardianheaderacl']['config'][$count]['header_regexplist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/headerregexplist.sample'));
            config_set_path("installedpackages/e2guardianheaderacl/config/$count/header_regexplist",base64_encode(file_get_contents($e2guardian_dir . '/lists/headerregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/headerregexplist." . $e2guardian_header['name'], ($e2guardian_header['regexp_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianheaderacl']['config'][$count]['header_regexplist']) : ""), LOCK_EX);

        //bannedregexpheaderlist
        $aclschedule[$e2guardian_header['name']]['bannedregexpheader'] = $e2guardian_header['aclschedule'];
        if ($e2guardian_header['banned_regexpheaderlist'] == "" && file_exists($e2guardian_dir . '/lists/bannedregexpheaderlist.sample')) {
            //$config['installedpackages']['e2guardianheaderacl']['config'][$count]['banned_regexpheaderlist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedregexpheaderlist.sample'));
            config_set_path("installedpackages/e2guardianheaderacl/config/$count/banned_regexpheaderlist",base64_encode(file_get_contents($e2guardian_dir . '/lists/bannedregexpheaderlist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/bannedregexpheaderlist." . $e2guardian_header['name'], ($e2guardian_header['banned_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianheaderacl']['config'][$count]['banned_regexpheaderlist']) : ""), LOCK_EX);

        //addheaderlist
        $aclschedule[$e2guardian_header['name']]['addregexpheader'] = $e2guardian_header['aclschedule'];
        if ($e2guardian_header['addheader_regexplist'] == "" && file_exists($e2guardian_dir . '/lists/addheaderregexplist.sample')) {
            //$config['installedpackages']['e2guardianheaderacl']['config'][$count]['addheader_regexplist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/addheaderregexplist.sample'));
            config_set_path("installedpackages/e2guardianheaderacl/config/$count/addheader_regexplist",base64_encode(file_get_contents($e2guardian_dir . '/lists/addheaderregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/addheaderregexplist." . $e2guardian_header['name'], ($e2guardian_header['addheader_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianheaderacl']['config'][$count]['addheader_regexplist']) : ""), LOCK_EX);

        $count++;
    }

    //Content ACL
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardiancontentacl']['config'])) {
        config_set_path("installedpackages/e2guardiancontentacl/config/0",array(
            'name' => 'Default',
            'aclschedule' => 'Always active',
            'description' => 'Default content setup'));
    }
    //loop on array
    $count = 0;
    foreach ($config['installedpackages']['e2guardiancontentacl']['config'] as $e2guardian_content) {
        //chech schedule
        e2g_check_sched($e2guardian_content['aclschedule']);

        //content_regexplist
        $aclschedule[$e2guardian_content['name']]['contentregexp'] = $e2guardian_content['aclschedule'];
        if ($e2guardian_content['content_regexplist'] == "" && file_exists($e2guardian_dir . '/lists/contentregexplist.sample')) {
            //$config['installedpackages']['e2guardiancontentacl']['config'][$count]['content_regexplist'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/contentregexplist.sample'));
            config_set_path("installedpackages/e2guardiancontentacl/config/$count/content_regexplist",base64_encode(file_get_contents($e2guardian_dir . '/lists/contentregexplist.sample')));
            $load_samples++;
        }
        file_put_contents($e2guardian_dir . "/lists/contentregexplist." . $e2guardian_content['name'], ($e2guardian_content['content_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardiancontentacl']['config'][$count]['content_regexplist']) : ""), LOCK_EX);
        $count++;
    }

    //Antivirus ACL
    //create a default setup if not exists
    /*if (!is_array($config['installedpackages']['e2guardianantivirusacl']['config'])) {
        $config['installedpackages']['e2guardianantivirusacl']['config'][0] = array();
    }

    $e2guardian_antivirus = $config['installedpackages']['e2guardianantivirusacl']['config'][0];
    //exceptionvirusmimetypelist
    if ($e2guardian_antivirus['mime_list'] == "" && file_exists($e2guardian_dir . '/lists/contentscanners/exceptionvirusmimetypelist.sample')) {
        $config['installedpackages']['e2guardianantivirusacl']['config'][0]['mime_list'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/contentscanners/exceptionvirusmimetypelist.sample'));
        $load_samples++;
    }
    file_put_contents($e2guardian_dir . "/lists/contentscanners/exceptionvirusmimetypelist", ($e2guardian_antivirus['mime_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianantivirusacl']['config'][0]['mime_list']) : ""), LOCK_EX);

    //exceptionvirussitelist
    if ($e2guardian_antivirus['site_list'] == "" && file_exists($e2guardian_dir . '/lists/contentscanners/exceptionvirussitelist.sample')) {
        $config['installedpackages']['e2guardianantivirusacl']['config'][0]['site_list'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/contentscanners/exceptionvirussitelist.sample'));
        $load_samples++;
    }
    file_put_contents($e2guardian_dir . "/lists/contentscanners/exceptionvirussitelist", ($e2guardian_antivirus['site_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianantivirusacl']['config'][0]['site_list']) : ""), LOCK_EX);

    //exceptionvirusurllist
    if ($e2guardian_antivirus['url_list'] == "" && file_exists($e2guardian_dir . '/lists/contentscanners/exceptionvirusurllist.sample')) {
        $config['installedpackages']['e2guardianantivirusacl']['config'][0]['url_list'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/contentscanners/exceptionvirusurllist.sample'));
        $load_samples++;
    }
    file_put_contents($e2guardian_dir . "/lists/contentscanners/exceptionvirusurllist", ($e2guardian_antivirus['url_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianantivirusacl']['config'][0]['url_list']) : ""), LOCK_EX);

    //exceptionvirusextensionlist
    if ($e2guardian_antivirus['extension_list'] == "" && file_exists($e2guardian_dir . '/lists/contentscanners/exceptionvirusextensionlist.sample')) {
        $config['installedpackages']['e2guardianantivirusacl']['config'][0]['extension_list'] = base64_encode(file_get_contents($e2guardian_dir . '/lists/contentscanners/exceptionvirusextensionlist.sample'));
        $load_samples++;
    }
    file_put_contents($e2guardian_dir . "/lists/contentscanners/exceptionvirusextensionlist", ($e2guardian_antivirus['extension_enabled'] ? e2_text_area_decode($config['installedpackages']['e2guardianantivirusacl']['config'][0]['extension_list']):""), LOCK_EX);
    */
    //log report
    $rf = E2GUARDIAN_SHAREDIR . "/languages/{$reportlanguage}/template.html";
    if(file_exists($rf) && !file_exists("$rf.sample")) {
        copy($rf, "$rf.sample");
    }

    /* Managed visual templates are package-owned and can be safely refreshed
     * on upgrade. Unknown HTML remains custom and is never overwritten. */
    $configured_report_template = e2_text_area_decode($e2guardian_log['report_file'] ?? '');
    $selected_block_template = (string)($e2guardian_log['block_template'] ?? '');
    $block_template_catalog = e2g_block_template_catalog();
    if ($selected_block_template === '' ||
        ($selected_block_template !== 'custom' && !isset($block_template_catalog[$selected_block_template]))) {
        $detected_block_template = e2g_detect_block_template($configured_report_template);
        $selected_block_template = $detected_block_template ?: ($configured_report_template === '' ? 'kontrol_dark' : 'custom');
        config_set_path('installedpackages/e2guardianlog/config/0/block_template', $selected_block_template);
        $e2guardian_log['block_template'] = $selected_block_template;
        $load_samples++;
    }

    $managed_report_template = e2g_block_template_path($selected_block_template);
    if ($managed_report_template !== false && file_exists($managed_report_template)) {
        $report_file = file_get_contents($managed_report_template);
        if ($configured_report_template !== $report_file) {
            config_set_path("installedpackages/e2guardianlog/config/0/report_file", base64_encode($report_file));
            $e2guardian_log['report_file'] = base64_encode($report_file);
            $load_samples++;
        }
    } elseif ($configured_report_template === '' && file_exists("$rf.sample")) {
        $report_file = file_get_contents("$rf.sample");
        $report_file = preg_replace('/<.*(html|head)>/', '', $report_file);
        //$config['installedpackages']['e2guardianlog']['config'][0]['report_file'] = base64_encode($report_file);
        config_set_path("installedpackages/e2guardianlog/config/0/report_file",base64_encode($report_file));
        $e2guardian_log['report_file'] = base64_encode($report_file);
        $load_samples++;
    }

    //exception ip list
    //create a default setup if not exists
    if (!is_array($config['installedpackages']['e2guardianips']['config'])) {
        config_set_path("installedpackages/e2guardianips/config/0",array("exceptioniplist" => "", "bannediplist" => ""));
    }
    // Exception IP list is user-managed; do not reload sample defaults when emptied.
    file_put_contents($e2guardian_dir . "/lists/exceptioniplist", e2_text_area_decode($config['installedpackages']['e2guardianips']['config'][0]['exceptioniplist']), LOCK_EX);
    file_put_contents($e2guardian_dir . "/lists/bannediplist", e2_text_area_decode($config['installedpackages']['e2guardianips']['config'][0]['bannediplist']), LOCK_EX);

    if (!is_array($config['installedpackages']['e2guardianusers']['config'])) {
        config_set_path("installedpackages/e2guardianusers/config/0", array(
            "exceptionuserlist" => "",
            "banneduserlist" => ""
        ));
    } elseif (!is_array($config['installedpackages']['e2guardianusers']['config'][0])) {
        config_set_path("installedpackages/e2guardianusers/config/0", array(
            "exceptionuserlist" => "",
            "banneduserlist" => ""
        ));
    } else {
        foreach (array("exceptionuserlist", "banneduserlist") as $user_list_key) {
            if (!array_key_exists($user_list_key, $config['installedpackages']['e2guardianusers']['config'][0])) {
                config_set_path("installedpackages/e2guardianusers/config/0/{$user_list_key}", "");
            }
        }
    }
    $e2guardian_users = $config['installedpackages']['e2guardianusers']['config'][0];
    file_put_contents(
        $e2guardian_dir . "/lists/authplugins/exceptionuserlist",
        kid_normalize_user_lines(e2_text_area_decode($e2guardian_users['exceptionuserlist'] ?? '')),
        LOCK_EX
    );
    file_put_contents(
        $e2guardian_dir . "/lists/authplugins/banneduserlist",
        kid_normalize_user_lines(e2_text_area_decode($e2guardian_users['banneduserlist'] ?? '')),
        LOCK_EX
    );

    //save schedules used on acls and it's current state
    file_put_contents("/tmp/e2g_scheds.txt",serialize($e2g_sched_in_use),LOCK_EX);

    //Filtergroups
    if (!is_array($config['installedpackages']['e2guardiangroups']['config'])) {
        config_set_path("installedpackages/e2guardiangroups/config/0", array(
            'name' => 'Default',
            'description' => 'Default e2guardian filtergroup',
            'siteacl' => "Default",
            'extensionacl' => "Default",
            'headeracl' => "Default",
            'contentacl' => "Default",
            'searchacl' => "Default",
            'urlacl' => "Default",
            'group_options' => "scancleancache,infectionbypasserrorsonly",
            'reportinglevel' => '3',
            'group_name_source' => 'name',
            'mode' => "1",
            'report_level' =>"global"));
    }

    if ($load_samples > 0) {
        write_config('Kontrol-ID default configuration saved.');
    }

    $groups = array("scancleancache", "hexdecodecontent", "blockdownloads", "deepurlanalysis", "infectionbypasserrorsonly", "disablecontentscan", "sslcheckcert", "sslmitm", "automitm", "nontls" ,"nonsni");
    //loop on array
    $count = 1;
    $user_xml = "";
    $filtergroupslist = "";
    foreach ($config['installedpackages']['e2guardiangroups']['config'] as $e2guardian_groups) {
        $e2guardian_group_name = strtolower($e2guardian_groups['name']);
        $dgfg[$count] = $e2guardian_group_name;
        $e2guardian_groups['blockdownloads'] = ($e2guardian_groups['blockdownloads'] ? $e2guardian_groups['blockdownloads'] : "off");
        $e2guardian_groups['weightedphrasemode'] = "0";
        $e2guardian_groups['naughtynesslimit'] = "0";
        $e2guardian_groups['searchtermlimit'] = "0";
        $e2guardian_groups['categorydisplaythreshold'] = "0";
        $e2guardian_groups['embeddedurlweight'] = "0";
        $e2guardian_groups['infectionbypass'] = "0";
        $e2guardian_groups['infectionbypasskey'] = "";
        $e2guardian_groups['infectionbypasserrorsonly'] = "off";
        $e2guardian_groups['disablecontentscan'] = "off";
        $e2guardian_groups['bypass'] = ($e2guardian_groups['bypass'] ? $e2guardian_groups['bypass'] : "0");
        $e2guardian_groups['infectionbypass'] = ($e2guardian_groups['infectionbypass'] ? $e2guardian_groups['infectionbypass'] : "0");
        $e2guardian_groups['maxuploadsize'] = (is_numeric($e2guardian_groups['maxuploadsize']) ? $e2guardian_groups['maxuploadsize'] : "-1");
        $groupreportinglevel = "reportinglevel = " . ($e2guardian_groups['reportinglevel'] == 'global' ? $reportlevel : $e2guardian_groups['reportinglevel']);
        $htmltemplate = "";
        switch (($e2guardian_groups['reportinglevel'] == 'global' ? $reportlevel : $e2guardian_groups['reportinglevel'])) {
            case "1":
            case "2":
                if (is_URL($e2guardian_groups['reportingcgi'])) {
                    $groupaccessdeniedaddress = "accessdeniedaddress = '" . $e2guardian_groups['reportingcgi'] . "'";
                    e2g_check_logdeniedcgi($e2guardian_log['logdeniedcgi']);
                } else {
                    if (is_URL ($e2guardian_log['reportingcgi'])) {
                        $groupaccessdeniedaddress = "accessdeniedaddress = '" . $e2guardian_log['reportingcgi'] . "'";
                        e2g_check_logdeniedcgi($e2guardian_log['logdeniedcgi']);
                    } else {
                        log_error('Kontrol-ID - Group ' . $e2guardian_groups['name'] . ' does not have a valid access denied cgi url.');
                        file_notice("Kontrol-ID - Group ",$error,"Kontrol-ID - " . $e2guardian_groups['name'] . gettext(" does not have a valid access denied cgi url."), "");
                    }
                }
                break;
            case "-1":
            case "0":
                $htmltemplate = "";
$groupaccessdeniedaddress = "";
$groupreportinglevel = "reportinglevel = 0";

break;
            case "3":
                $groupaccessdeniedaddress = "";
                $htmltemplate = "htmltemplate='kontrol-id-block.html'";
                break;
            default:
                $groupaccessdeniedaddress = "";
        }

        /* Keep the two established GUI values, but distinguish their intent:
         * sslmitm means full HTTPS inspection; automitm by itself means the
         * engine may forge a certificate only after the domain policy blocks
         * the request.  The engine requires sslmitm=on as the cryptographic
         * capability switch even in that selective mode. */
        $https_inspection_mode = e2guardian_group_https_inspection_mode($e2guardian_groups);

        // assign all options selected under group_options
        foreach ($groups as $group) {
            $e2guardian_groups[$group] = (preg_match("/$group/", $e2guardian_groups['group_options']) ? "on" : "off");
        }
        if ($https_inspection_mode === 'selective') {
            $e2guardian_groups['sslmitm'] = 'on';
        }

        //story file options
        switch ($e2guardian_groups['grouptype']) {

            case "Unfiltered":
                $group_type  = "#Unfiltered access\n";
                $group_type .= "function(checkrequest)\n";
                $group_type .= "if(true) return setexception\n";
                $group_type .= "function(thttps-checkrequest)\n";
                $group_type .= "if(true) return setexception\n";
                break;

            case "BlockAll":
                $group_type  = "#Block all sites\n";
                $group_type .= "function(checkrequest)\n";
                $group_type .= "if(true,,105) return setblock\n";
                $group_type .= "function(sslexceptioncheck)\n";
                $group_type .= "function(localsslcheckrequest)\n";
                break;

            case "DenyIp":
                $group_type  = "#Deny ip sites\n";
                $group_type .= "function(checkblanketblock)\n";
                $group_type .= "if(siteisip,,505) return setblock\n";
                $group_type .= "function(sslcheckblanketblock)\n";
                $group_type .= "if(siteisip,,507) return setblock\n";
                break;

            case "ExceptionSitesOnly":
                $group_type  = "#ExceptionSitesOnly\n";
                $group_type .= "function(checkblanketblock)\n";
                $group_type .= "if(true,,502) return setblock\n";
                $group_type .= "function(sslcheckblanketblock)\n";
                $group_type .= "if(true,,506) return setblock\n";
                break;

            default:
                $group_type = "# Normal filtering group type\n";
        }

        if ($https_inspection_mode === 'selective') {
            /* Do not proactively set gomitm.  ConnectionHandler will set it
             * only after a domain/SNI policy block (or an upstream failure)
             * while automitm is enabled, allowing the branded block page to
             * be delivered without intercepting permitted sites. */
            $sslcheckmitmgreyonly = "# Selective MITM: allowed HTTPS remains tunnelled\n";
            $sslcheckmitmgreyonly .= "function(sslcheckmitm)\n";
            $sslcheckmitmgreyonly .= "if(true) return false\n";
        } elseif (($e2guardian_groups['onlymitmsslgrey'] ?? 'off') == "on") {
            $sslcheckmitmgreyonly = "function(sslcheckmitm)\n";
            $sslcheckmitmgreyonly .= "if(true) return sslcheckmitmgreyonly\n";
        } else {
            $sslcheckmitmgreyonly = "#Normal ssl filtering if enabled\n";
        }

        if ($e2guardian_groups['blockdownloads'] == "off") {
            $blockdownloads = "";
        } else {
            $blockdownloads  = "function(checkresponse)\n";
            $blockdownloads .= "if(viruscheckset) checknoscantypes\n";
            $blockdownloads .= "if(urlin,exceptionfile) return true\n";
            $blockdownloads .= "if(mimein, exceptionmime) return true\n";
            $blockdownloads .= "if(extensionin, exceptionextension) return true\n";
            $blockdownloads .= "if(true,,750) return setblock";
        }

        if ($e2guardian_groups['nontls'] == "on" || $e2guardian_groups['nonsni'] == "on") {
            $allowtunnel = "function(checksni)\n";
            if ($e2guardian_groups['nontls'] == "off") {
              $allowtunnel .= "ifnot(tls,,511) return setblock\n";
            } else {
              $allowtunnel .= "ifnot(tls,,511) return setexception\n";
            }
            $allowtunnel .= "ifnot(hassniset,,512) return setexception";
        }

        // temp v5 static lists
        $tlist_dirs = array('contentscanners');
        foreach ($tlist_dirs as $tlist_dir) {
            if ( ! is_dir(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tlist_dir}")) {
                mkdir(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tlist_dir}",0755);
            }
        }
        $tlist = array ("nocheckcertsiteiplist",
                           "bannedsiteiplistwithbypass",
                        "contentscanners/exceptionvirussiteiplist",
                        "exceptionfilesiteiplist",
                        "refererexceptionsiteiplist",
                        "embededreferersiteiplist",
                        "refererexceptionsiteiplist",
                        "exceptionsiteiplist",
                        "greysslsiteiplist",
                        "greysiteiplist",
                        "bannedsslsiteiplist",
                        "bannedsiteiplist",
                        "nocheckcertsitelist",
                        "bannedsitelistwithbypass",
                        "contentscanners/exceptionvirussitelist",
                        "refererexceptionsitelist",
                        "embededreferersitelist",
                        "refererexceptionsitelist",
                        "greysslsitelist",
                        "bannedsslsitelist",
                        "bannedurllistwithbypass",
                        "contentscanners/exceptionvirusurllist",
                        "refererexceptionurllist",
                        "embededrefererurllist",
                        "refererexceptionurllist",
                        "bannedsearchoveridelist",
                        "bannedsearchlist",
                        "localbannedsearchlist",
                        "contentscanners/exceptionvirusmimetypelist",
                        "bannedmimeitypelist",
                        "bannedregexpuseragentlist",
                        "searchregexplist",
                        "exceptionregexpuseragentlist",
                         "localgreysslsitelist",
            "contentscanners/exceptionvirusextensionlist",
                        "urlredirectregexplist");
        foreach ($tlist as $tl) {
            if ( ! file_exists(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tl}.g_{$e2guardian_groups['name']}")) {
                if ( file_exists (E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tl}.sample")) {
                    copy (E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tl}.sample", E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tl}.g_{$e2guardian_groups['name']}");
                } else {
                    file_put_contents(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$tl}.g_{$e2guardian_groups['name']}","",LOCK_EX);
                }
            }
        }

        //create group list files
        $lists = array(
            "siteacl" => array("exceptionsite", "bannedsite", "greysite", "exceptionfilesite", "logsite", "sslsiteregexp","bannedsitewithbypass"),
            "urlacl" => array("bannedurl", "greyurl", "exceptionurl", "exceptionregexpurl", "bannedregexpurl", "urlregexp", "exceptionfileurl", "logurl", "logregexpurl"),
            "contentacl" => array("contentregexp"),
            "extensionacl" => array("exceptionextension", "exceptionmimetype", "bannedextension", "bannedmimetype"),
            "headeracl" => array("headerregexp", "bannedregexpheader", "exceptionregexpheader", "addheaderregexp", "exceptionregexpuseragent"),
            "searchacl" => array("searchlistbanned", "searchlistoveride", "searchlistregexp")
        );

        foreach ($lists as $list_key => $list_array) {
            // verify groups acls to avoid errors on empty acl group options
            if (!preg_match("/\w+/", $e2guardian_groups[$list_key])) {
                log_error("Kontrol-ID - Configuration warning: group {$e2guardian_group_name} {$list_key} cannot be empty. Loading sample values.");
            }
            foreach ($list_array as $list_value) {
                //read all access lists applied to this group option
                foreach (explode(",", $e2guardian_groups[$list_key]) as $dacl) {
                    if (!is_array(${$list_value})) {
                        ${$list_value} = array();
                    }

                    //print "$dacl {$list_value} {$aclschedule[$dacl][$list_value]} {$e2g_sched_in_use[$aclschedule[$dacl][$list_value]]}\n";
                    if (	$aclschedule[$dacl][$list_value] == "" ||
                        $aclschedule[$dacl][$list_value] == "Always active" ||
                        $e2g_sched_in_use[$aclschedule[$dacl][$list_value]]) {
                        $dacl = (preg_match("/\w+/", $dacl) ? $dacl : "sample");
                        $ft = E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$list_value}list.{$dacl}";
                        if (file_exists($ft)) {
                            $file_temp = file_get_contents($ft) . "\n";
                        }
                    } else {
                        $file_temp = "# acl {$dacl} {$list_value} is configured but current time is out of {$aclschedule[$dacl][$list_value]} schedule";
                    }
                    ${$list_value} = array_merge(explode("\n", $file_temp), ${$list_value});
                }
                //remove comments and blank lines
                $save_array = array_unique(preg_grep("/^(\w|\"|\'|\/|\.|\<|\(|\*|\^|\# acl |\#listcategory|\#noconvert|\#ENDLIST)/", ${$list_value}));

                //add a package warning
                array_unshift($save_array, "#Do not edit this file.", "#It's created by e2guardian package and overwritten every config save.");

                //save group file and unset array
                //file_put_contents(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$list_value}list.g_{$e2guardian_groups['name']}", implode("\n", array_unique(${$list_value})) . "\n", LOCK_EX);
                file_put_contents(E2GUARDIAN_DIR . "/etc/e2guardian/lists/{$list_value}list.g_{$e2guardian_groups['name']}", implode("\n",$save_array) . "\n", LOCK_EX);
                unset(${$list_value});
            }
        }

        $e2_dir = E2GUARDIAN_DIR;

        //remove localchecks from common.story
        $c_story_file = E2GUARDIAN_ETCDIR . "/common.story";
        if (file_exists($c_story_file)) {
          $c_story = file($c_story_file);
          $c_story_count = 0;
          $nc_story_file = "";
          foreach($c_story as $c_story_line) {
              if (preg_match("/^\w.*, local\w+/", $c_story_line)) {
                  $c_story_count++;
                  $nc_story_file .= "#". $c_story_line;
              } else {
                  $nc_story_file .= $c_story_line;
              }
          }
          if ($c_story_count > 0) {
              file_put_contents($c_story_file, $nc_story_file, LOCK_EX);
          }
        }
        include(E2GUARDIAN_PKGDIR . "/e2guardian_story.template");
        file_put_contents($e2guardian_dir . "/g_" . $e2guardian_groups['name'] . ".story", $dg_story, LOCK_EX);

        include(E2GUARDIAN_PKGDIR . "/e2guardianfx.conf.template");
        file_put_contents($e2guardian_dir . "/e2guardianf" . $count . ".conf", $dgf, LOCK_EX);

        $import_users = array();
        if (is_array($config['installedpackages']['e2guardianusers']) &&
            $config['installedpackages']['e2guardianusers']['config'][0][$e2guardian_group_name] != "") {
            $import_users = explode("\n", base64_decode($config['installedpackages']['e2guardianusers']['config'][0][$e2guardian_group_name]));
        }
        /* Kontrol-ID keeps AD-derived membership outside e2guardianusers so a
         * directory refresh cannot overwrite administrators' manual exceptions.
         * The optional cache is merged only while generating the runtime map. */
        if (is_file('/usr/local/pkg/kontrol_id.inc')) {
            require_once('/usr/local/pkg/kontrol_id.inc');
            if (function_exists('kontrol_id_e2guardian_policy_users')) {
                $import_users = array_merge(
                    $import_users,
                    kontrol_id_e2guardian_policy_users($e2guardian_groups['name'])
                );
            }
        }
        // Normalize old backups and directory members without changing config.xml.
        kid_normalize_user_lines(implode("\n", $import_users), $user_names);
        $import_users = array_keys($user_names);
        asort($import_users);
        if (!empty($import_users)) {
            foreach ($import_users as $new_user) {
                $filtergroupslist .= $new_user . "=filter" . $count . "\n";
            }
        }
        if (is_array($config['installedpackages']['e2guardianips']) &&
            $config['installedpackages']['e2guardianips']['config'][0][$e2guardian_group_name] != "") {
            $import_ips = explode("\n", base64_decode($config['installedpackages']['e2guardianips']['config'][0][$e2guardian_group_name]));
            asort($import_ips);
            $config['installedpackages']['e2guardianips']['config'][0][$e2guardian_group_name] = base64_encode(implode("\n", $import_ips));
            foreach ($import_ips as $new_ip) {
                                if (preg_match("/(\S+)\s+(.*)/", $new_ip, $matches)) {
                                        $comment = ltrim($matches[2]);
                                        $filtergroupsiplist .= $matches[1] . " = filter" . $count . ($comment !== '' ? " #{$comment}" : "") . "\n";
                                } elseif (preg_match("/(\S+)/", $new_ip, $matches)) {
                                        $filtergroupsiplist .= $matches[1] . " = filter" . $count . "\n";
                }
            }
        }
        is_countable($import_users) ? $filtergroup_count = count($import_users) : $filtergroup_count=0;
        is_countable($import_ips) ? $filtergroupip_count = count($import_ips) : $filtergroupip_count=0;
// 		$filtergroup_count = count($import_users);
// 		$filtergroupip_count = count($import_ips);
               //Default group catch all unauth groups as well non listed users.
               //Always expose the first group in the Users tab so every group can be edited.
               $user_xml .=<<<EOF
        <field>
            <name>{$e2guardian_groups['name']} ({$filtergroup_count})</name>
            <type>listtopic</type>
        </field>
        <field>
            <fieldname>{$e2guardian_group_name}</fieldname>
            <fielddescr>{$e2guardian_groups['name']}</fielddescr>
            <description><![CDATA[One username per line. Names are saved in lowercase and can belong to only one manual group. Comments keep their original case.<br>Example: kontrol\smith #John Smith]]></description>
            <type>textarea</type>

            <cols>80</cols><rows>12</rows>
            <encoding>base64</encoding>
        </field>
EOF;
        $ips_xml .=<<<EOF
        <field>
            <name>{$e2guardian_groups['name']} ({$filtergroupip_count})</name>
            <type>listtopic</type>
        </field>
        <field>
            <fieldname>{$e2guardian_group_name}</fieldname>
            <fielddescr>{$e2guardian_groups['name']}</fielddescr>
            <description><![CDATA[Include ip addresses and or ip addresses/netmask for this group one per line<br>Hint:192.168.1.0/255.255.255.0<br>192.168.1.5]]></description>
            <type>textarea</type>

            <cols>80</cols><rows>12</rows>
            <encoding>base64</encoding>
        </field>
EOF;

        $count++;
    }
    if ($user_xml == "") {
        $user_xml .=<<<EOF
        <field>
            <name>Users</name>
            <type>listtopic</type>
        </field>
        <field>
            <fielddescr>Users</fielddescr>
            <fieldname>info_checkbox</fieldname>
            <type>info</type>
            <description><![CDATA[Kontrol-ID users are required only when you have more then one group.<br>All unauthenticated users or unlisted users will match first filter group.]]></description>
        </field>
EOF;
    }
        //Create/update filtergroupslist
        file_put_contents($e2guardian_dir . "/lists/authplugins/filtergroupslist", $filtergroupslist, LOCK_EX);
        //Create/update filtergroupsiplist
        $ip_group_body = trim(preg_replace('/\s*=\s*/', '=', $filtergroupsiplist));
        file_put_contents(
                $e2guardian_dir . "/lists/authplugins/ipgroups",
                ($ip_group_body !== '' ? $ip_group_body . "\n" : ''),
                LOCK_EX
        );

        $map_header = "#Do not edit this file.\n#It's created by e2guardian package and overwritten every config save.\n";

        //Create/update default user mapping list used by the pre-auth storyboard
        $default_map_body = trim($filtergroupslist);
        if ($default_map_body === '') {
                $default_map_body = "#No explicit user mappings defined";
        }
        file_put_contents($e2guardian_dir . "/lists/authplugins/defaultusermap", $map_header . $default_map_body . "\n", LOCK_EX);

        //Create/update IP map list used by the pre-auth storyboard
        $ip_map_body = $ip_group_body;
        if ($ip_map_body === '') {
                $ip_map_body = "#No IP based filter overrides defined";
        }
        file_put_contents($e2guardian_dir . "/lists/authplugins/ipmap", $map_header . $ip_map_body . "\n", LOCK_EX);

        //Ensure ancillary storyboard lists exist
        $port_map_body = ($filterport ? $filterport . "=filter1" : "#No port based filter overrides defined");
        file_put_contents($e2guardian_dir . "/lists/authplugins/portmap", $map_header . $port_map_body . "\n", LOCK_EX);
        file_put_contents($e2guardian_dir . "/lists/browser", $map_header . "#Populate this list with User-Agent rules when needed\n", LOCK_EX);
        $kontrol_id_tls_bypass = trim((string)($e2guardian['kontrol_id_tls_bypass_sites'] ?? ''));
        $nomitm_body = ($kontrol_id_tls_bypass !== '') ?
            $kontrol_id_tls_bypass . "\n" :
            "#No Kontrol-ID TLS inspection bypass sites configured\n";
        file_put_contents($e2guardian_dir . "/lists/nomitm", $map_header . $nomitm_body, LOCK_EX);
    e2guardian_write_gateway_rules_file();
    //Create/update userlist xml file
    $ips_xml_header = file_get_contents(E2GUARDIAN_PKGDIR . "/e2guardian_ips_header.template");
    $user_xml_header = file_get_contents(E2GUARDIAN_PKGDIR . "/e2guardian_users_header.template");
    $user_xml_footer = file_get_contents(E2GUARDIAN_PKGDIR . "/e2guardian_users_footer.template");
    file_put_contents(E2GUARDIAN_PKGDIR . "/e2guardian_users.xml", $user_xml_header . $user_xml . $user_xml_footer, LOCK_EX);
    file_put_contents(E2GUARDIAN_PKGDIR . "/e2guardian_ips.xml", $ips_xml_header . $ips_xml . $user_xml_footer, LOCK_EX);

    //Create report template
    if (is_dir(E2GUARDIAN_SHAREDIR . "/languages/{$reportlanguage}")) {
        $runtime_html = e2g_render_block_portal_link(e2_text_area_decode($e2guardian_log['report_file']),
            kontrol_id_get_settings(), $reportlanguage);
        file_put_contents(e2g_block_runtime_template_path($reportlanguage), $runtime_html, LOCK_EX);
    }
    //check blacklist download files
    file_put_contents("/root/e2guardian_custom.script", base64_decode($e2guardian_blacklist['custom_script']), LOCK_EX);
    if (!$install_process && $_POST["force_download"]) {
        log_error("Blacklist update process started");
        file_notice("Kontrol-ID", $error, "Kontrol-ID - " . gettext("Blacklist update process started"), "");
        if ($e2guardian_blacklist['enable_custom_script']) {
            mwexec_bg("/root/e2guardian_custom.script");
        } else {
            require_once(E2GUARDIAN_WWWDIR . "/e2guardian.php");
            fetch_blacklist();
        }
    }

    //Update blacklist categories on Acls
    if (!$install_process && !$_POST["force_download"] && $_POST["force_update"]) {
        require_once(E2GUARDIAN_WWWDIR . "/e2guardian.php");
        /* Re-apply the categories already installed under lists/blacklists.
         * The downloaded archive is only an update source and may no longer
         * exist, so this action must not try to extract blacklist.tgz again. */
        read_lists();
    } elseif (!$install_process && !$_POST["force_download"] && $_POST["liston"]) {
        require_once(E2GUARDIAN_WWWDIR . "/e2guardian.php");
        read_lists(false);
    }
    /* The standalone engine must retain read access to the package-owned
     * keytab and PKI after dropping privileges.  Use the dedicated proxy
     * account instead of the generic nobody account; the generator below
     * also assigns its runtime configuration and log trees accordingly. */
    $daemonuser = 'proxy';
    $daemongroup = 'proxy';
    $filtergroups = ($count > 1?($count -1):1);
    $filterip = "";
    $checkip_list = array("127.0.0.1");
    $filterports = "filterports = " . $filterport;
    $mapportstoips = "mapportstoips = off";
    foreach (explode(",", $e2guardian['interface']) as $i => $iface) {
        $real_ifaces[] = dg_get_real_interface_address($iface);
        if ($real_ifaces[$i][0]) {
            $filterip .= "filterip = " . $real_ifaces[$i][0] . "\n";
            if (!in_array($real_ifaces[$i][0], $checkip_list, true)) {
                $checkip_list[] = $real_ifaces[$i][0];
            }
        }
    }
    if (!empty($e2guardian['kid_mobile_port']) && !empty($e2guardian['kid_mobile_ip'])) {
        if ($filterip === '') { throw new Exception('Select an IPv4 interface for the desktop proxy.'); }
        $filterports = str_repeat("filterports = " . (int)$filterport . "\n", substr_count($filterip, "\n"));
        $filterports .= "filterports = " . (int)$e2guardian['kid_mobile_port'];
        $filterip .= "filterip = " . $e2guardian['kid_mobile_ip'] . "\n";
        $mapportstoips = "mapportstoips = on";
    }
    $filterip = ($filterip == "" ? "filterip = " : $filterip);
    $checkip = "checkip = " . implode(":", $checkip_list);
    $ssl_proxy_port = $e2guardian['ssl_proxy_port'] ? $e2guardian['ssl_proxy_port'] : "8081";
    $transparenthttpsport = ($enablessl === "on") ?
        "transparenthttpsport = {$ssl_proxy_port}" :
        "# transparenthttpsport disabled (TLS is handled by the upstream Squid chain)";
    $icap_port_value = trim((string)($e2guardian['icapport'] ?? ''));
    $icapport = (ctype_digit($icap_port_value) && (int)$icap_port_value > 0 && (int)$icap_port_value <= 65535) ?
        "icapport = {$icap_port_value}" :
        "# icapport disabled";
    include(E2GUARDIAN_PKGDIR . "/e2guardian.conf.template");


    //log rotation script
    e2g_log_info("Checking log rotation");
    $lrt_file = E2GUARDIAN_WWWDIR . "/e2guardian_logrotate.php";
    $cron_cmd = E2GUARDIAN_BINDIR . "/php -q {$lrt_file}";
    if ($logrotate == "on") {
        e2g_log_info("Log rotate on");
        e2g_check_cron($cron_cmd, "create", $cronminute, $cronhour);
    } else {
        file_put_contents($lrt_file, "", LOCK_EX);
        e2g_check_cron($cron_cmd, "remove");
    }

    //watchdog script;
    $cron_cmd = E2GUARDIAN_BINDIR . "/e2g_watchdog.sh";
    if (KONTROL_ID_POLICY_MODE) {
        // The native service owns restarts. Remove a cron job left by the
        // pre-standalone package so it cannot revive the legacy process.
        e2g_check_cron("/bin/sh $cron_cmd", "remove");
        e2g_stop_watchdog_processes();
        if (is_file($cron_cmd)) {
            @unlink($cron_cmd);
        }
    } elseif ($e2guardian['watchdog'] == "on") {
        e2g_check_cron("/bin/sh $cron_cmd", "create");
        if ($e2guardian['parentmode'] == 'local') {
            //e2g parent
            $parent_pid = "/var/run/squid/e2gsquid.pid";
            $parent_cmd = E2GUARDIAN_RCDIR . "/e2parent.sh start";
            $watchdog_parent = e2g_watchdog_script($parent_pid, $parent_cmd, "parent");
        }
        //e2g watchdog
        $we2g_pid = "/var/run/e2guardian.pid";
        $we2g_cmd = E2GUARDIAN_RCDIR . "/e2guardian.sh start";
        $watchdog_e2g = e2g_watchdog_script($we2g_pid,$we2g_cmd,"e2guardian");
        //e2g main squid process
        if (is_array($config['installedpackages']['squid'])) {
            $squid_cfg = $config['installedpackages']['squid']['config'][0];
                        if ($squid_cfg['enable_squid'] == "on") {
                                $msqd_pid = "/var/run/squid/squid.pid";
                                $msqd_cmd = E2GUARDIAN_SBINDIR . "/squid -f " . E2GUARDIAN_SQUIDCONFDIR . "/squid.conf";
                $watchdog_squid = e2g_watchdog_script($msqd_pid, $msqd_cmd, "squid");
            }
        }
        $watchdog_lines = array(
            "#!/bin/sh",
            "if [ \"\$1\" != \"--locked\" ]; then",
            "\texec /usr/bin/lockf -st 0 /var/run/e2g_watchdog.lock /bin/sh \"\$0\" --locked",
            "fi",
            "for a in 00 10 20 30 40 50",
            "do",
            "\t{$watchdog_e2g}",
            "\t{$watchdog_parent}",
            "\t{$watchdog_squid}",
            "\tsleep 10",
            "done",
        );
        $watchdog = implode("\n", $watchdog_lines) . "\n";
        $watchdog = preg_replace('/^\\x27\\s*$/m', '', $watchdog);
        file_put_contents($cron_cmd, $watchdog, LOCK_EX);
    } else {
        e2g_stop_watchdog_processes();
        file_put_contents($cron_cmd, "", LOCK_EX);
        e2g_check_cron("/bin/sh $cron_cmd", "remove");
    }

    // Check acl schedules
        $cron_cmd = E2GUARDIAN_BINDIR . "/php -q " . E2GUARDIAN_WWWDIR . "/e2guardian_scheds.php";
    if (sizeof($e2g_sched_in_use) > 1) {
        e2g_check_cron($cron_cmd, "create");
    } else {
        e2g_check_cron($cron_cmd, "remove");
    }

        $cron_cmd = E2GUARDIAN_BINDIR . "/freshclam";
    $cron_field= array('day' => '*' , '02days' => '*/2', 'week' => '*/7');
    e2g_check_cron($cron_cmd, "remove");
        $cron_cmd = E2GUARDIAN_BINDIR . "/php " . E2GUARDIAN_WWWDIR . "/e2guardian.php fetch_blacklist";
    if ($e2guardian_blacklist['cron']) {
        e2g_check_cron($cron_cmd, "create", "20", "0", $cron_field[$e2guardian_blacklist['cron']]);
    } else {
        e2g_check_cron($cron_cmd, "remove");
    }
        $cron_cmd = E2GUARDIAN_BINDIR . "/php " . E2GUARDIAN_WWWDIR . "/e2guardian_ldap.php";
    if (is_array($config['installedpackages']['e2guardiangroups']['config'])) {
        foreach ($config['installedpackages']['e2guardiangroups']['config'] as $e2guardian_groups) {
            $e2_group_source = ($e2guardian_groups['groupnamesource'] != "" ? $e2guardian_groups['groupnamesource'] : "name");
            if (preg_match('/(\d+)(h|m)/', $e2guardian_groups['freq'], $matches)) {
                switch ($matches[2]){
                    case 'm':
                        e2g_check_cron("{$cron_cmd} $e2_group_source '{$e2guardian_groups[$e2_group_source]}'", "create", "*/{$matches[1]}", "*");
                        break;
                    case 'h':
                        e2g_check_cron("{$cron_cmd} $e2_group_source '{$e2guardian_groups[$e2_group_source]}'", "create",  "0", "*/{$matches[1]}");
                        break;
                }
            } else {
                e2g_check_cron("{$cron_cmd} $e2_group_source '{$e2guardian_groups[$e2_group_source]}'", "remove");
            }
        }
    }

    write_config('Kontrol-ID scheduled tasks updated.');

        $dirs = array(
                E2GUARDIAN_ETCDIR . '/lists/bannedrooms/',
                KONTROL_ID_LOGDIR);

    foreach ($dirs as $dir) {
        if (!is_dir($dir)) {
            mkdir ($dir, 0755, true);
        }
    }

    //update file owner
        mwexec("chown -R $daemonuser:$daemongroup " . E2GUARDIAN_ETCDIR);
    mwexec("chown -R $daemonuser:$daemongroup " . escapeshellarg(KONTROL_ID_LOGDIR));

    // The language catalog is loaded at daemon startup, not by USR1.
    // Preserve this pending change across separate Save and Apply requests.
    $previous_engine_config = @file_get_contents($e2guardian_dir . '/e2guardian.conf');
    if (KONTROL_ID_POLICY_MODE && is_string($previous_engine_config) &&
        preg_match('~^\h*language\h*=\h*[\'\"]([a-z0-9_-]+)[\'\"]~m', $previous_engine_config, $previous_language) &&
        $previous_language[1] !== $reportlanguage) {
        file_put_contents(KONTROL_ID_LANGUAGE_RESTART_FILE, $reportlanguage . "\n", LOCK_EX);
    }
    //create config files
    file_put_contents($e2guardian_dir . "/e2guardian.conf", $dg, LOCK_EX);

    //check virus_scanner options
        $libexec_dir = E2GUARDIAN_LIBEXECDIR . "/e2guardian/";
    if ($install_process == true) {
        update_output_window("Skipping clamav check during package install.");
    }
    if (preg_match("/clamd/", $e2guardian_config['content_scanners']) && $install_process == false) {
        if (!(file_exists('/var/db/clamav/main.cvd') || file_exists('/var/db/clamav/main.cld'))) {
            file_notice("Kontrol-ID",$error,"Kontrol-ID - " . gettext("No antivirus database found for clamav, running freshclam in background."), "");
            log_error('No antivirus database found for clamav, running freshclam in background. Content-scanner may not work until freshclam finishes.');
                   mwexec_bg(E2GUARDIAN_BINDIR . '/freshclam && ' . E2GUARDIAN_RCDIR . '/clamav-clamd');
        }
        //clamdscan.conf e2guardian file
                $cconf = E2GUARDIAN_ETCDIR . "/contentscanners/clamdscan.conf";
                if (!file_exists($cconf)) {
                        if (file_exists($cconf . '.sample')) {
                                @copy($cconf . '.sample', $cconf);
                        } else {
                                @file_put_contents($cconf, "plugname = 'clamdscan'\n#clamdudsfile = '/var/run/clamav/clamd.sock'\n", LOCK_EX);
                        }
                }
                if (file_exists($cconf)) {
                        $cconf_file = file_get_contents($cconf);
                        if (preg_match('/#clamdudsfile/', $cconf_file)) {
                                $cconf_file = preg_replace('/#clamdudsfile/', 'clamdudsfile', $cconf_file);
                                file_put_contents($cconf, $cconf_file, LOCK_EX);
                        }
                }
        //clamd conf file
        $cconf = E2GUARDIAN_DIR . "/etc/clamd.conf";
        $cconf_file = file_get_contents($cconf);
        if (preg_match("/User (\w+)/", $cconf_file, $matches)) {
            #clamd script file
            $script = E2GUARDIAN_RCDIR . '/clamav-clamd';
            $script_file = file($script);
            $new_clamav_startup = "";
            $cpreg_m[0] = "@NO@";
                        $cpreg_m[1] = "@" . E2GUARDIAN_DIR . "@";
            $cpreg_r[0] = "YES";
            $cpreg_r[1] = E2GUARDIAN_DIR;
            foreach ($script_file as $script_line) {
                if (preg_match("/command=/", $script_line)) {
                    $new_clamav_startup .= 'if [ ! -d /var/run/clamav ];then /bin/mkdir /var/run/clamav;fi' . "\n";
                    $new_clamav_startup .= 'if [ ! -d /var/db/clamav ];then /bin/mkdir /var/db/clamav;fi' . "\n";
                    $new_clamav_startup .= 'if [ ! -d /var/log/clamav ];then /bin/mkdir -p /var/log/clamav;fi' . "\n";
                    $new_clamav_startup .= "chown -R " . $matches[1] . " /var/run/clamav\n";
                    $new_clamav_startup .= "chown -R " . $matches[1] . " /var/db/clamav\n";
                    $new_clamav_startup .= "chown -R " . $matches[1] . " /var/log/clamav\n";
                    $new_clamav_startup .= $script_line;
                } elseif (!preg_match("/(mkdir|chown|sleep|mailscanner)/", $script_line)) {
                    $new_clamav_startup .= preg_replace($cpreg_m, $cpreg_r, $script_line);
                }
            }
            file_put_contents($script, $new_clamav_startup, LOCK_EX);
            chmod ($script, 0755);

            if (file_exists('/var/run/e2guardian.pid') && is_process_running('clamd')) {
                log_error('Stopping clamav-clamd');
                mwexec("$script stop");
            }
            unlink_if_exists("/tmp/.dguardianipc");
            unlink_if_exists("/tmp/.dguardianurlipc");
            if (!is_process_running('clamd')) {
                log_error('Starting clamav-clamd');
                mwexec_bg("$script start");
            }
        }
    }
    //mark config changes
    if (!$install_process && !$_POST["force_update"] && !$_POST["force_download"] && !$_POST["liston"]) {
        mark_subsystem_dirty('e2guardian');
    }
    if ($install_process == true) {
        clear_subsystem_dirty('e2guardian');
    }
}

function e2g_check_cron($cron_cmd, $action, $min = "*", $hour = "*", $mday = "*", $month = "*", $wday = "*"){

    //Remove current job
    install_cron_job($cron_cmd, false, "0", "*", "*", "*", "*", "root", false);
    install_cron_job($cron_cmd . ' > /dev/null', false, "0", "*", "*", "*", "*", "root", false);
    if ($action == "create") {
        //Install a new job
        install_cron_job($cron_cmd . ' > /dev/null', true, $min, $hour, $mday, $month, $wday, "root", false);
    }
}

function e2g_stop_watchdog_processes() {
    $watchdog_cmd = E2GUARDIAN_BINDIR . "/e2g_watchdog.sh";
    // pkill returns 1 when nothing matches; that is normal during boot and
    // must not become a GUI notice from mwexec().
    @exec('/usr/bin/pkill -f ' . escapeshellarg($watchdog_cmd) .
        ' >/dev/null 2>&1');
}

function e2guardian_pid_is_e2guardian($pid) {
    if (!is_numeric($pid) || ((int)$pid <= 0)) {
        return false;
    }

    $command = array();
    exec('/bin/ps -p ' . escapeshellarg((string)((int)$pid)) . ' -o args= 2>/dev/null', $command, $retval);
    if ($retval != 0 || empty($command)) {
        return false;
    }

    $command = trim(implode(' ', $command));
    return (strpos($command, E2GUARDIAN_SBINDIR . '/kontrol-id') === 0 ||
        strpos($command, E2GUARDIAN_SBINDIR . '/e2guardian') === 0 ||
        preg_match('/(^|[[:space:]])(kontrol-id|e2guardian)([[:space:]]|$)/', $command));
}

function e2guardian_running_pids() {
    $pids = array();
    $pidfile = KONTROL_ID_PIDFILE;

    if (file_exists($pidfile)) {
        $pid = trim(@file_get_contents($pidfile));
        if (e2guardian_pid_is_e2guardian($pid)) {
            $pids[] = (int)$pid;
        }
    }

    $process_pattern = '^' . E2GUARDIAN_SBINDIR . '/(kontrol-id|e2guardian)([[:space:]]|$)';
    exec('/usr/bin/pgrep -f ' . escapeshellarg($process_pattern) . ' 2>/dev/null', $pgrep_pids);
    exec('/usr/bin/pgrep -x e2guardian 2>/dev/null', $name_pids);
    exec('/usr/bin/pgrep -x kontrol-id 2>/dev/null', $kontrol_name_pids);

    foreach (array_merge($pgrep_pids, $name_pids, $kontrol_name_pids) as $pid) {
        $pid = trim($pid);
        if (is_numeric($pid)) {
            $pids[] = (int)$pid;
        }
    }

    $pids = array_values(array_unique(array_filter($pids, function($pid) {
        return ($pid > 0);
    })));

    return $pids;
}

function e2guardian_processes_running() {
    return (count(e2guardian_running_pids()) > 0);
}

function e2guardian_legacy_processes_running() {
    $legacy = array();
    foreach (e2guardian_running_pids() as $pid) {
        $command = array();
        $retval = 0;
        exec('/bin/ps -p ' . (int)$pid . ' -o args= 2>/dev/null', $command, $retval);
        if ($retval === 0 && !empty($command) &&
            strpos(trim(implode(' ', $command)), E2GUARDIAN_SBINDIR . '/e2guardian') === 0) {
            $legacy[] = (int)$pid;
        }
    }
    return $legacy;
}

function e2guardian_stop_legacy_processes() {
    $legacy = e2guardian_legacy_processes_running();
    if (empty($legacy)) {
        return true;
    }

    e2g_log_info('[Kontrol-ID] Stopping the legacy engine process before switching executable names.');
    foreach ($legacy as $pid) {
        mwexec('/bin/kill -TERM ' . (int)$pid);
    }
    if (!e2guardian_wait_for_process_state(false, 15)) {
        e2g_log_warning('[Kontrol-ID] Legacy engine did not stop after SIGTERM; refusing to start a competing listener.');
        return false;
    }
    @unlink(KONTROL_ID_PIDFILE);
    return true;
}

function e2guardian_wait_for_process_state($running, $timeout) {
    $deadline = time() + $timeout;
    do {
        if (e2guardian_processes_running() == $running) {
            return true;
        }
        sleep(1);
    } while (time() < $deadline);

    return (e2guardian_processes_running() == $running);
}

function e2guardian_force_restart() {
    // Force Restart is an operational recovery path when reload/rc restart leaves stuck workers behind.
    $script = KONTROL_ID_SERVICE_SCRIPT;
    $pidfile = KONTROL_ID_PIDFILE;
    $stop_timeout = 5;
    $start_timeout = 5;

    log_error('[Kontrol-ID] Force restart requested from GUI');
    log_error('[Kontrol-ID] Stopping watchdog before force restart');
    e2g_stop_watchdog_processes();

    $pids = e2guardian_running_pids();
    if (count($pids) > 0) {
        $pid_list = implode(' ', $pids);
        log_error('[Kontrol-ID] Force killing legacy engine PID(s): ' . $pid_list);
        mwexec('/bin/kill -KILL ' . $pid_list . ' 2>/dev/null');
    } else {
        log_error('[Kontrol-ID] No running legacy engine PID found before force restart');
    }

    if (!e2guardian_wait_for_process_state(false, $stop_timeout)) {
        $pids = e2guardian_running_pids();
        if (count($pids) > 0) {
            $pid_list = implode(' ', $pids);
            log_error('[Kontrol-ID] Retrying KILL for remaining legacy engine PID(s): ' . $pid_list);
            mwexec('/bin/kill -KILL ' . $pid_list . ' 2>/dev/null');
            sleep(1);
        }
    }

    if (e2guardian_processes_running()) {
        log_error('[Kontrol-ID] Legacy engine processes still exist after KILL during force restart');
        return gettext('Force Restart failed: Kontrol-ID process(es) still exist after kill -KILL. Check the Kontrol-ID logs.');
    }

    if (file_exists($pidfile)) {
        log_error('[Kontrol-ID] Removing stale pidfile before force restart start');
        unlink_if_exists($pidfile);
    }

    if (!file_exists($script)) {
        log_error('[Kontrol-ID] Cannot start the gateway engine after force restart because its rc.d script is missing');
        return gettext('Force Restart failed: Kontrol-ID rc.d script was not found. Apply the package configuration and try again.');
    }

    log_error('[Kontrol-ID] Starting the gateway engine after force restart');
    mwexec_bg($script . ' start');

    if (e2guardian_wait_for_process_state(true, $start_timeout)) {
        log_error('[Kontrol-ID] Force restart completed and the gateway engine is running');
        return gettext('Force Restart completed. Kontrol-ID PID(s) were killed forcefully and the service was started again.');
    }

    log_error('[Kontrol-ID] The gateway engine did not return after the force restart command');
    return gettext('Force Restart executed, but Kontrol-ID does not appear to be running. Check the Kontrol-ID logs.');
}

function e2guardian_prepare_gateways_view() {
    global $config, $evaledvar;

    if (!is_array($evaledvar)) {
        return;
    }

    foreach ($evaledvar as &$rule) {
        $stype = strtolower(trim((string)($rule['src_type'] ?? $rule['srctype'] ?? 'any')));
        $sval = trim((string)($rule['src_value'] ?? $rule['srcvalue'] ?? ''));
        switch ($stype) {
            case 'ip':
                $rule['srctypedisp'] = gettext("IP / Subnet / Range");
                $rule['srcvaluedisp'] = ($sval !== '') ? $sval : "*";
                break;
            case 'user':
                $rule['srctypedisp'] = gettext("Authenticated User(s)");
                $rule['srcvaluedisp'] = ($sval !== '') ? $sval : "*";
                break;
            case 'any':
            default:
                $rule['srctypedisp'] = gettext("Any Source");
                $rule['srcvaluedisp'] = "*";
                break;
        }

        $dtype = strtolower(trim((string)($rule['dst_type'] ?? $rule['dsttype'] ?? 'any')));
        $dval = trim((string)($rule['dst_value'] ?? $rule['dstvalue'] ?? ''));
        switch ($dtype) {
            case 'domain':
                $rule['dsttypedisp'] = gettext("Domain / Wildcard");
                $rule['dstvaluedisp'] = ($dval !== '') ? $dval : "*";
                break;
            case 'url':
                $rule['dsttypedisp'] = gettext("URL / Path");
                $rule['dstvaluedisp'] = ($dval !== '') ? $dval : "*";
                break;
            case 'ip':
                $rule['dsttypedisp'] = gettext("IP / Subnet / Range");
                $rule['dstvaluedisp'] = ($dval !== '') ? $dval : "*";
                break;
            case 'any':
            default:
                $rule['dsttypedisp'] = gettext("Any Destination");
                $rule['dstvaluedisp'] = "*";
                break;
        }
    }
}

function e2guardian_cloneable_lists() {
    return array(
        'e2guardiangroups' => array(
            'xml' => 'e2guardian_groups.xml',
            'label' => 'group'
        ),
        'e2guardiansiteacl' => array(
            'xml' => 'e2guardian_site_acl.xml',
            'label' => 'site ACL'
        ),
        'e2guardianurlacl' => array(
            'xml' => 'e2guardian_url_acl.xml',
            'label' => 'URL ACL'
        ),
        'e2guardianfileacl' => array(
            'xml' => 'e2guardian_file_acl.xml',
            'label' => 'file ACL'
        ),
        'e2guardianheaderacl' => array(
            'xml' => 'e2guardian_header_acl.xml',
            'label' => 'header ACL'
        ),
        'e2guardiancontentacl' => array(
            'xml' => 'e2guardian_content_acl.xml',
            'label' => 'content ACL'
        ),
        'e2guardiansearchacl' => array(
            'xml' => 'e2guardian_search_acl.xml',
            'label' => 'search ACL'
        )
    );
}

function e2guardian_unique_clone_name($source_name, $items) {
    $base_name = preg_replace('/[^A-Za-z0-9_]/', '', (string)$source_name);
    if ($base_name === '') {
        $base_name = 'Item';
    }
    $base_name .= 'Copy';
    $used_names = array();
    foreach ((array)$items as $item) {
        if (is_array($item) && isset($item['name'])) {
            $used_names[strtolower(trim((string)$item['name']))] = true;
        }
    }
    $candidate = $base_name;
    $suffix = 2;
    while (isset($used_names[strtolower($candidate)])) {
        $candidate = $base_name . $suffix;
        $suffix++;
    }
    return $candidate;
}

function e2guardian_load_clone_draft(&$package) {
    if (basename((string)($_SERVER['SCRIPT_NAME'] ?? '')) !== 'pkg_edit.php' ||
        !isset($_REQUEST['e2g_clone_source']) || !is_numeric($_REQUEST['e2g_clone_source']) ||
        !isset($_REQUEST['id']) || !is_numeric($_REQUEST['id']) || !is_array($package)) {
        return;
    }

    $lists = e2guardian_cloneable_lists();
    $package_name = (string)($package['name'] ?? '');
    if (!isset($lists[$package_name]) ||
        basename((string)($_REQUEST['xml'] ?? '')) !== $lists[$package_name]['xml']) {
        return;
    }

    $items = config_get_path("installedpackages/{$package_name}/config", array());
    $source_id = (int)$_REQUEST['e2g_clone_source'];
    $draft_id = (int)$_REQUEST['id'];
    if (!isset($items[$source_id]) || !is_array($items[$source_id]) || isset($items[$draft_id])) {
        return;
    }

    $expected_id = 0;
    while (array_key_exists($expected_id, $items)) {
        $expected_id++;
    }
    if ($draft_id !== $expected_id) {
        return;
    }

    $draft = $items[$source_id];
    $draft['name'] = e2guardian_unique_clone_name((string)($draft['name'] ?? ''), $items);

    /* This exists only in the current PHP request.  pkg_edit.php reads the
     * draft as if it were a new row, but config.xml remains untouched until
     * the user submits the regular Save form. */
    config_set_path("installedpackages/{$package_name}/config/{$draft_id}", $draft);

    /* A successful clone Save must return to a fresh list response with the
     * Apply banner already visible.  Mark dirty after write_config() and use
     * a unique redirect URL so the browser cannot reuse the pre-save list. */
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $late_command = trim((string)($package['custom_add_php_command_late'] ?? ''));
        if ($late_command !== '') {
            $late_command .= "\n";
        }
        $package['custom_add_php_command_late'] = $late_command . "mark_subsystem_dirty('e2guardian');";
        $package['aftersaveredirect'] = '/pkg.php?xml=' . rawurlencode($lists[$package_name]['xml']) .
            '&e2g_saved=' . rawurlencode(sprintf('%.6f', microtime(true)));
    }
}

function e2guardian_prepare_clone_list(&$package) {
    global $evaledvar;

    if (basename((string)($_SERVER['SCRIPT_NAME'] ?? '')) !== 'pkg.php' ||
        !is_array($package) || !is_array($evaledvar)) {
        return;
    }
    $lists = e2guardian_cloneable_lists();
    $package_name = (string)($package['name'] ?? '');
    if (!isset($lists[$package_name])) {
        return;
    }

    $package['adddeleteeditpagefields']['columnitem'][] = array(
        'fieldname' => 'cloneaction',
        'fielddescr' => 'Clone',
        'allow_html' => true
    );
    $xml = htmlspecialchars($lists[$package_name]['xml'], ENT_QUOTES | ENT_HTML401);
    foreach ($evaledvar as $index => &$item) {
        if (!is_array($item)) {
            continue;
        }
        $script = '';
        if ((int)$index === 0) {
            $script = '<script type="text/javascript">' .
                'function e2guardianCloneItem(xml,id){' .
                'if(!confirm("Open an unsaved clone draft for editing?")){return;}' .
                'var f=document.createElement("form");f.method="post";f.action="/e2guardian_clone.php";' .
                'var values={xml:xml,clone_id:id};' .
                'values[(window.csrfMagicName||"__csrf_magic")]=(window.csrfMagicToken||"");' .
                'Object.keys(values).forEach(function(k){var i=document.createElement("input");' .
                'i.type="hidden";i.name=k;i.value=values[k];f.appendChild(i);});' .
                'document.body.appendChild(f);f.submit();}' .
                '</script>';
        }
        $item['cloneaction'] = $script . '<a href="#" class="fa-regular fa-clone" ' .
            'onclick="e2guardianCloneItem(\'' . $xml . '\',' . (int)$index . ');return false;" ' .
            'title="Clone this item"></a>';
    }
    unset($item);
}

function e2guardian_expand_blacklist_include_fields(&$package) {
    if (!is_array($package) ||
        !in_array((string)($package['name'] ?? ''), array('e2guardiansiteacl', 'e2guardianurlacl'), true) ||
        !is_array($package['fields']['field'] ?? null)) {
        return;
    }

    $script_added = false;
    foreach ($package['fields']['field'] as &$field) {
        if (!in_array((string)($field['fieldname'] ?? ''), array('banned_includes', 'exception_includes'), true)) {
            continue;
        }
        if (!$script_added) {
            $field['description'] = (string)($field['description'] ?? '') .
                '<script type="text/javascript">events.push(function(){' .
                '$(\'select[name="banned_includes[]"],select[name="exception_includes[]"]\')' .
                '.attr(\'size\',10).css({height:\'auto\',minHeight:\'14.5em\'});' .
                '});</script>';
            $script_added = true;
        }
    }
    unset($field);
}

function e2guardian_check_config() {
    global $savemsg, $config, $pkg;

    e2guardian_load_clone_draft($pkg);
    e2guardian_adjust_kontrol_id_directory_gui($pkg);
    e2guardian_prepare_clone_list($pkg);
    e2guardian_expand_blacklist_include_fields($pkg);

    if (!isset($config['installedpackages']['e2guardian']['config'][0]['enable'])) {
        return 1;
    }

    if (isset($_REQUEST['apply'])) {
        e2guardian_start("no", false, true);
        return;
    }
    if (is_subsystem_dirty('e2guardian')) {
        $savemsg  = gettext("Kontrol-ID configuration has been changed.") . "<br>" . gettext("The changes must be applied for them to take effect.");
            $savemsg .= "</div><div class='pull-right'><button type='button' onclick=\"location.href='{$_SERVER['REQUEST_URI']}&apply=apply changes'\" class='btn btn-success'>";
        $savemsg .= gettext("Apply Changes") . "</button><a>&nbsp;&nbsp;</a>";
    }
    return 0;
}

function e2guardian_adjust_kontrol_id_directory_gui(&$package) {
    $kontrol_id = config_get_path('installedpackages/kontrolid/config/0', array());
    $integration_enabled = is_array($kontrol_id) &&
        (($kontrol_id['engine_integration'] ?? '') === 'on' ||
        ($kontrol_id['e2guardian_integration'] ?? '') === 'on');
    if (!is_array($package) || !$integration_enabled ||
        !is_file('/usr/local/pkg/kontrol_id.inc')) {
        return;
    }
    $full_https_inspection = e2guardian_has_full_https_inspection_group();
    if (is_array($package['tabs']['tab'] ?? null)) {
        $package['tabs']['tab'] = array_values(array_filter(
            $package['tabs']['tab'],
            function ($tab) use ($full_https_inspection) {
                $tab_name = (string)($tab['text'] ?? '');
                if (strcasecmp($tab_name, 'LDAP') === 0) {
                    return false;
                }
                /* Full URL paths inside HTTPS are not visible in selective
                 * mode.  Preserve every saved URL ACL, but hide its editor
                 * until at least one group enables full HTTPS inspection. */
                if (!$full_https_inspection && strcasecmp($tab_name, 'URL Lists') === 0) {
                    return false;
                }
                return true;
            }
        ));
    }
    if (($package['name'] ?? '') !== 'e2guardiangroups' ||
        !is_array($package['fields']['field'] ?? null)) {
        return;
    }
    $legacy_fields = array('groupnamesource', 'ldap', 'useraccountcontrol', 'freq');
    $fields = array();
    $notice_added = false;
    foreach ($package['fields']['field'] as $field) {
        $is_ldap_topic = ($field['type'] ?? '') === 'listtopic' &&
            strcasecmp((string)($field['name'] ?? ''), 'LDAP') === 0;
        if ($is_ldap_topic || in_array($field['fieldname'] ?? '', $legacy_fields, true)) {
            if (!$notice_added) {
                $fields[] = array(
                    'fielddescr' => 'Active Directory membership',
                    'type' => 'info',
                    'description' => 'This Kontrol-ID instance is managed by Kontrol-ID. Configure Kerberos-based AD group membership under <a href="/kontrol_id_policy.php">Services &gt; Kontrol-ID &gt; AD Policy Mapping</a>. No LDAP bind account is required.'
                );
                $notice_added = true;
            }
            continue;
        }
        $fields[] = $field;
    }
    $package['fields']['field'] = $fields;
}

function e2guardian_kontrol_id_managed_icap_enabled() {
    $kontrol_id = config_get_path('installedpackages/kontrolid/config/0', array());
    $e2guardian = config_get_path('installedpackages/e2guardian/config/0', array());
    $squid = config_get_path('installedpackages/squid/config/0', array());

    return (is_array($kontrol_id) && is_array($e2guardian) && is_array($squid) &&
        ($kontrol_id['enable'] ?? '') === 'on' &&
        ($kontrol_id['squid_integration'] ?? '') === 'on' &&
        ($kontrol_id['e2guardian_integration'] ?? '') === 'on' &&
        (($e2guardian['enable'] ?? '') === 'on' || ($e2guardian['enable_dg'] ?? '') === 'on') &&
        ctype_digit((string)($e2guardian['icapport'] ?? '')) &&
        (int)$e2guardian['icapport'] > 0 &&
        ($squid['enable_squid'] ?? '') === 'on');
}

function e2guardian_wait_for_icap_endpoint($port, $endpoint, $method, $timeout = 35) {
    $deadline = microtime(true) + $timeout;
    $request = "OPTIONS icap://127.0.0.1:{$port}/{$endpoint} ICAP/1.0\r\n" .
        "Host: 127.0.0.1\r\n\r\n";

    do {
        $errno = 0;
        $errstr = '';
        $socket = @fsockopen('127.0.0.1', $port, $errno, $errstr, 1);
        if (is_resource($socket)) {
            stream_set_timeout($socket, 1);
            @fwrite($socket, $request);
            $response = '';
            while (!feof($socket) && strlen($response) < 4096) {
                $line = fgets($socket);
                if ($line === false) {
                    break;
                }
                $response .= $line;
                if (trim($line) === '') {
                    break;
                }
            }
            fclose($socket);
            if (preg_match('/^ICAP\/1\.0\s+200\b/im', $response) &&
                preg_match('/^Methods:\s*' . preg_quote($method, '/') . '\b/im', $response)) {
                return true;
            }
        }
        usleep(250000);
    } while (microtime(true) < $deadline);

    return false;
}

function e2guardian_refresh_managed_squid_icap(&$savemsg) {
    if (!e2guardian_kontrol_id_managed_icap_enabled()) {
        return true;
    }

    $e2guardian = config_get_path('installedpackages/e2guardian/config/0', array());
    $icap_port = (int)$e2guardian['icapport'];
    $icap_ready = e2guardian_wait_for_icap_endpoint($icap_port, 'request', 'REQMOD') &&
        e2guardian_wait_for_icap_endpoint($icap_port, 'response', 'RESPMOD');
    if (!$icap_ready) {
        log_error('[Kontrol-ID] Managed ICAP did not become ready after applying the configuration. Squid was not reconfigured.');
        mark_subsystem_dirty('e2guardian');
        $savemsg = gettext('Kontrol-ID configuration was generated, but its ICAP request/response endpoints did not become ready. The previous Squid configuration was left running; review the Kontrol-ID logs and apply again.');
        return false;
    }

    $squid_bin = '/usr/local/sbin/squid';
    $squid_conf = '/usr/local/etc/squid/squid.conf';
    if (!is_process_running('squid')) {
        log_error('[Kontrol-ID] Managed ICAP is ready; Squid is not running, so no ICAP connection refresh was required.');
        return true;
    }
    if (!is_executable($squid_bin) || !is_file($squid_conf)) {
        log_error('[Kontrol-ID] Managed ICAP is ready, but the Squid binary or configuration file is missing.');
        mark_subsystem_dirty('e2guardian');
        $savemsg = gettext('Kontrol-ID ICAP is ready, but Squid could not be reconfigured because its binary or configuration file is missing.');
        return false;
    }

    $parse_output = array();
    $parse_status = 0;
    exec(escapeshellarg($squid_bin) . ' -k parse -f ' . escapeshellarg($squid_conf) . ' 2>&1',
        $parse_output, $parse_status);
    if ($parse_status !== 0) {
        log_error('[Kontrol-ID] Refusing to refresh Squid after ICAP restart because squid -k parse failed: ' .
            implode(' | ', array_slice($parse_output, -10)));
        mark_subsystem_dirty('e2guardian');
        $savemsg = gettext('Kontrol-ID ICAP is ready, but Squid configuration validation failed. Squid was not reconfigured.');
        return false;
    }

    $reload_status = mwexec(escapeshellarg($squid_bin) . ' -k reconfigure -f ' . escapeshellarg($squid_conf));
    if ($reload_status !== 0 || !is_process_running('squid')) {
        log_error('[Kontrol-ID] Squid did not accept the ICAP connection refresh after Kontrol-ID restart.');
        mark_subsystem_dirty('e2guardian');
        $savemsg = gettext('Kontrol-ID ICAP is ready, but Squid did not accept the ICAP connection refresh. Review the Squid logs and apply again.');
        return false;
    }

    log_error('[Kontrol-ID] Managed ICAP request/response endpoints are ready; Squid connections were refreshed.');
    return true;
}

function e2guardian_start($via_rpc = "no", $install_process = false, $force_start = false) {
    global $g, $config, $savemsg;

    clear_subsystem_dirty('e2guardian');

    if (!$force_start) {
        if (e2guardian_check_config() <> 0) {
            return;
        }
    }

    if (is_array($config['installedpackages']['e2guardian']['config'])) {
                $e2g_cfg = $config['installedpackages']['e2guardian']['config'][0];
        } else {
                log_error('Cannot find Kontrol-ID daemon configuration');
        }

    /* The Kontrol-ID policy package owns only the generator and GUI.  The
     * standalone engine package owns the rc.d service, PID and Kerberos
     * environment.  Never recreate the legacy e2guardian.sh service here. */
    if (KONTROL_ID_POLICY_MODE) {
        $enabled = (($e2g_cfg['enable'] ?? '') === 'on' ||
            ($e2g_cfg['enable_dg'] ?? '') === 'on');
        if ($enabled) {
            mwexec('/usr/sbin/sysrc kontrol_id_enable=YES');
            if (!e2guardian_stop_legacy_processes()) {
                mark_subsystem_dirty('e2guardian');
                $savemsg = gettext('Kontrol-ID could not stop the legacy engine process. The new listener was not started.');
                return false;
            }
            $running = e2guardian_processes_running();
            $apply_action = (string)($e2g_cfg['applyaction'] ?? '-r');
            if ($running && $apply_action === '-r' && is_file(KONTROL_ID_LANGUAGE_RESTART_FILE)) {
                e2g_log_info('[Kontrol-ID] Report language changed; restarting to load the selected message catalog.');
                $apply_action = 'rc.d';
            }
            if (!$running) {
                e2g_log_info('[Kontrol-ID] Starting the native service while applying configuration.');
                $status = mwexec(escapeshellarg(KONTROL_ID_SERVICE_SCRIPT) . ' start');
            } elseif ($apply_action === '-r') {
                e2g_log_info('[Kontrol-ID] Reloading lists and groups with USR1; active connections are preserved.');
                $status = mwexec(escapeshellarg(KONTROL_ID_ENGINE_BINARY) . ' -g');
            } elseif ($apply_action === '-Q') {
                e2g_log_info('[Kontrol-ID] Replacing the running engine using its native -Q action.');
                $preflight = mwexec(escapeshellarg(KONTROL_ID_SERVICE_SCRIPT) . ' resourcecheck');
                $status = ($preflight === 0) ? mwexec('/usr/bin/env ' .
                    'KRB5_CONFIG=/usr/local/etc/kontrol-id/krb5.conf ' .
                    'KRB5_KTNAME=/var/db/kontrol-id-domain/krb5.keytab ' .
                    escapeshellarg(KONTROL_ID_ENGINE_BINARY) . ' -Q') : $preflight;
            } else {
                e2g_log_info('[Kontrol-ID] Restarting the native rc.d service while applying configuration.');
                $status = mwexec(escapeshellarg(KONTROL_ID_SERVICE_SCRIPT) . ' restart');
            }
            if ($status !== 0) {
                mark_subsystem_dirty('e2guardian');
                $savemsg = gettext('Kontrol-ID could not be started. Review the engine log and generated configuration.');
                return false;
            }
            @unlink(KONTROL_ID_LANGUAGE_RESTART_FILE);
        } else {
            mwexec(escapeshellarg(KONTROL_ID_SERVICE_SCRIPT) . ' stop');
            mwexec('/usr/sbin/sysrc kontrol_id_enable=NO');
        }
        $device_settings = kontrol_id_get_settings();
        if (!empty($device_settings['iot_devices'])) {
            kontrol_id_iot_write(kontrol_id_iot_active($device_settings));
        }
        if (function_exists('filter_configure')) {
            filter_configure();
        }
        return true;
    }

    //as main squid daemon looks for any squid copy running, lets create an alias for us
    $our_squid = E2GUARDIAN_SBINDIR . "/e2guid";
    if (!file_exists($our_squid) && $e2g_cfg['parentmode'] == 'local') {
        system(E2GUARDIAN_RCDIR . "/e2parent.sh stop");
        symlink(E2GUARDIAN_SBINDIR . "/squid", $our_squid);
    }

    //squid parent start stop script
    $parent_pid = "/var/run/squid/e2gsquid.pid";
        $parent_cmd = $our_squid . ' -f ' . E2GUARDIAN_ETCDIR . '/squidparent.conf';
    $start  = "\nif [ ! -d /var/squid/lib/ssl_db2/certs ];then\n\t";
    $start .= "mkdir -p /var/squid/lib\n\t";
    $start .= E2GUARDIAN_SQUIDLIBEXECDIR . "/ssl_crtd -c -s /var/squid/lib/ssl_db2\nfi\n";
    $start .= "if [ -f {$parent_pid} ];then\n\t";
    $start .= "cat {$parent_pid} | xargs ps ||\n\t";
    $start .= "{$parent_cmd}\nelse\n\t";
    $start .= "{$parent_cmd}\nfi\n";
    $stop  = "if [ -f {$parent_pid} ];then\n\t";
    $stop .= "kill `cat {$parent_pid}`\nfi";
    write_rcfile(array("file" => "e2parent.sh", "start" => $start, "stop" => $stop));

        $script = E2GUARDIAN_RCDIR . '/e2guardian.sh';
        $script_parent = E2GUARDIAN_RCDIR . '/e2parent.sh';
        unlink_if_exists(E2GUARDIAN_RCDIR . '/e2guardian');
    $squid_parent_pid = "/var/run/squid/e2gsquid.pid";

    if ($e2g_cfg['enable'] == "on" || $e2g_cfg['enable_dg'] == "on") {
                chmod(KONTROL_ID_ENGINE_BINARY,0755);
                copy(E2GUARDIAN_PKGDIR . '/e2guardian_rc.template', $script);
        chmod ($script, 0755);
        $max_threads = "sysctl kern.threads.max_threads_per_proc=20480";
        if (e2guardian_processes_running()) {
            switch ($e2g_cfg['applyaction']){
                case "rc.d":
                    e2g_log_info("Restarting e2g with rc.d script");
                    mwexec("$script stop");
                    sleep(2);
                                 mwexec_bg("$script start");
                    break;
                case "-r":
                    e2g_log_info("Sending USR1 to e2g processes");
                                        mwexec_bg("$max_threads;" . KONTROL_ID_ENGINE_BINARY . " -g");
                    break;
                default:
                    e2g_log_info("Restarting e2g by sending -Q action to e2g binaries");
                                        mwexec_bg("$max_threads;" . KONTROL_ID_ENGINE_BINARY . " -Q");
                    break;
            }
        } else {
            log_error('[Kontrol-ID] Starting service while applying configuration');
            mwexec_bg("$script start");
        }
        //force local squid daemon stop or start depending on config files
        $parent_status = ( $e2g_cfg['parentmode'] == 'local' ? "stop" : "start");
        mwexec_bg("$script_parent $parent_status");
        if (function_exists('filter_configure')) {
            filter_configure();
        }
        e2guardian_refresh_managed_squid_icap($savemsg);
    } else {
        if (e2guardian_processes_running()) {
            log_error('Kontrol-ID is disabled, stopping process...');
            mwexec_bg("$script stop");
        }
        mwexec_bg("$script_parent stop");
        if (file_exists($script)) {
            chmod ($script, 444);
        }
    }
    if (!file_exists(E2GUARDIAN_DIR . '/etc/e2guardian/lists/phraselists/pornography/weighted_russian_utf8')) {
        file_put_contents(E2GUARDIAN_DIR . '/etc/e2guardian/lists/phraselists/pornography/weighted_russian_utf8', "", LOCK_EX);
    }

    //check ca certs hashes
    check_ca_hashes();

    // Kontrol-ID owns a single HA profile for identity and filtering policy.
    // Do not bounce an XMLRPC-applied change back to the master.
    if (!isset($boot_process) && $via_rpc !== "yes" &&
        empty($GLOBALS['kontrol_id_managed_resync']) &&
        function_exists('kontrol_id_sync_on_changes')) {
        kontrol_id_sync_on_changes();
    }

    // Retain the legacy policy-only synchronizer when this package is used
    // without the Kontrol-ID manager.
    if (!function_exists('kontrol_id_sync_on_changes') &&
        (!isset($boot_process) || $via_rpc == "yes")) {
        /* Uses XMLRPC to synchronize the changes to a remote node */
        if (is_array($config['installedpackages']['e2guardiansync']['config'])) {
            $e2_sync = $config['installedpackages']['e2guardiansync']['config'][0];
            $synconchanges = $e2_sync['synconchanges'];
            $synctimeout = $e2_sync['synctimeout'];
            switch ($synconchanges) {
                case "manual":
                    if (is_array($e2_sync['row'])) {
                        $rs = $e2_sync['row'];
                    } else {
                        log_error("[Kontrol-ID] XMLRPC sync is enabled, but no hosts are configured to receive the Kontrol-ID configuration.");
                        return;
                    }
                    break;
                case "auto":
                    if (is_array($config['hasync'])) {
                        $system_carp = $config['hasync'];
                        $rs[0]['ipaddress'] = $system_carp['synchronizetoip'];
                        $rs[0]['username'] = $system_carp['username'];
                        $rs[0]['password'] = $system_carp['password'];
                        $rs[0]['sync_type'] = "xmlrpc";
                        if (!is_ipaddr($system_carp['synchronizetoip'])) {
                            log_error("[Kontrol-ID] xmlrpc sync is enabled but there is no system backup hosts to push squid config.");
                            return;
                        }
                    } else {
                        log_error("[Kontrol-ID] xmlrpc sync is enabled but there is no system backup hosts to push squid config.");
                        return;
                    }
                    break;
                default:
                    return;
                break;
            }
            if (is_array($rs)) {
                log_error("[Kontrol-ID] xmlrpc sync is starting.");
                foreach ($rs as $sh) {
                    if ($sh['syncdestinenable']) {
                        // Only sync enabled replication targets
                        $sync_to_ip = $sh['ipaddress'];
                        $port = $sh['syncport'];
                        $username = $sh['username'] ?: 'admin';
                        $password = $sh['password'];
                        $protocol = $sh['syncprotocol'];

                        $error = '';
                        $valid = TRUE;

                        if ($password == "") {
                            $error = "Password parameter is empty. ";
                            $valid = FALSE;
                        }
                        if (!is_ipaddr($sync_to_ip) && !is_hostname($sync_to_ip) && !is_domain($sync_to_ip)) {
                            $error .= "Misconfigured Replication Target IP Address or Hostname. ";
                            $valid = FALSE;
                        }
                        if (!is_port($port)) {
                            $error .= "Misconfigured Replication Target Port. ";
                            $valid = FALSE;
                        }
                        if ($valid) {
                            e2guardian_do_xmlrpc_sync($sync_to_ip, $port, $protocol, $username, $password, $synctimeout);
                        } else {
                            log_error("[Kontrol-ID] XMLRPC sync with '{$sync_to_ip}' aborted due to the following error(s): {$error}");
                        }

                    }
                }
                log_error("[Kontrol-ID] xmlrpc sync is ending.");
            }
        }
    }
}

function e2guardian_validate_input($post, &$input_errors) {
    global $config, $pkg, $id;
    if (($pkg['name'] ?? '') === 'e2guardianusers') {
        kid_validate_user_lists($_POST, $config['installedpackages']['e2guardiangroups']['config'] ?? array(), $input_errors);
        $post = $_POST;
    }
        if (is_array($config['installedpackages']['e2guardian'])) {
                $settings = $config['installedpackages']['e2guardian']['config'][0];
        } else {
                $settings = array();
        }

        $post['defined_ip_proxy_off'] = e2g_sanitize_bypass_field(
            $post['defined_ip_proxy_off'] ?? '',
            'transparent source bypass field'
        );
        $post['defined_ip_proxy_off_dest'] = e2g_sanitize_bypass_field(
            $post['defined_ip_proxy_off_dest'] ?? '',
            'transparent destination bypass field'
        );
        $_POST['defined_ip_proxy_off'] = $post['defined_ip_proxy_off'];
        $_POST['defined_ip_proxy_off_dest'] = $post['defined_ip_proxy_off_dest'];
    if (!empty($post['icapport']) &&
        (!ctype_digit((string)$post['icapport']) || (int)$post['icapport'] < 1 || (int)$post['icapport'] > 65535)) {
        $input_errors[] = 'Kontrol-ID ICAP port must be between 1 and 65535.';
    }


        if ( is_array($post['scan_options']) && bp_in_array('logclienthostnames', $post['scan_options']) &&
            !bp_in_array('reverseclientiplookups', $post['scan_options'])) {
        $input_errors[] = "Scan option 'Log client hostnames' needs 'Reverse client ip lookups' to be selected as well.";
    }
    if (is_array($post['group_options']) && sizeof ($post['group_options']) > 0) {
        $_POST['lgroupoptions'] = implode (" ", $post['group_options']);
    }
    if ($post['banned_sitelist'] != "") {
        $includes = explode ("\n",$post['banned_sitelist']);
        foreach ($includes as $cline) {
            if (preg_match("/^.Include\<(\S+)\>/", $cline, $clm)){
                if (!file_exists($clm[1])) {
                    $input_errors[] = "$clm[1] listed on banned config text area does not exists on file system";
                    $input_errors[] = "Comment or remove this line before save config again.";
                }
            }
        }
    }
    if ($post['banned_urllist'] != "") {
        $includes = explode ("\n",$post['banned_urllist']);
        foreach ($includes as $cline) {
            if (preg_match("/^.Include\<(\S+)\>/", $cline, $clm)){
                if (!file_exists($clm[1])) {
                    $input_errors[] = "$clm[1] listed on banned config text area does not exists on file system";
                    $input_errors[] = "Comment or remove this line before save config again.";
                }
            }
        }
    }

    if ($post['reportinglevel'] != "") {
         $rpa = array ( 'global' => 'Use Global log option',
                 '-1' => 'Stealth mode',
                '0' => 'Just say Access Denied',
                '1' => 'Report why but not what',
                '2' => 'Report fully',
                '3' => 'Use HTML template');
        $_POST['lreportinglevel'] = $rpa[$post['reportinglevel']];
    }

    if ($post['report_language'] != "") {
        $e2glog = $config['installedpackages']['e2guardianlog']['config'][0];
        if ($_POST['report_file'] == "" || $post['report_language'] != $e2glog['report_language']) {
            $rf = e2g_block_runtime_template_path($post['report_language']);
            if (!is_file($rf)) {
                $rf = E2GUARDIAN_SHAREDIR . "/languages/{$post['report_language']}/template.html";
            }
            if (file_exists($rf) && ! file_exists("{$rf}.sample")) {
                copy ($rf, "{$rf}.sample");
            }
            $rf .= ".sample";
            if( file_exists($rf)) {
                $report_file = file_get_contents($rf);
                $_POST['report_file'] = preg_replace('/<.*(html|head)>/', '', $report_file);
            }
        }
    }

    if (array_key_exists('block_template', $post)) {
        $selected_block_template = (string)$post['block_template'];
        $block_template_catalog = e2g_block_template_catalog();
        if ($selected_block_template !== 'custom' && !isset($block_template_catalog[$selected_block_template])) {
            $input_errors[] = 'The selected block page template is invalid.';
        } elseif ($selected_block_template !== 'custom') {
            $managed_report_template = e2g_block_template_path($selected_block_template);
            if ($managed_report_template === false || !is_readable($managed_report_template)) {
                $input_errors[] = 'The selected block page template is not available on this system.';
            } else {
                $_POST['report_file'] = file_get_contents($managed_report_template);
            }
        }
    }

    if ($post['reportingcgi'] != "") {
        if (! is_URL($post['reportingcgi'])) {
            $input_errors[] = "Reporting cgi/dynamic url is invalid.";
        }
    }

    if ($post['parentmode'] == "local" && $post['dca'] == "") {
         $input_errors[] = "Kontrol-ID needs a configured CA while using automatic parent proxy mode.";
    }
        if ($post['parentmode'] == "remote") {
                if ($post['proxyip'] == "") {
                        $input_errors[] = "Kontrol-ID proxy ip cannot be empty in manual parent mode.";
                }
                 if ($post['proxyport'] == "" || !is_numeric($post['proxyport'])) {
                        $input_errors[] = "Kontrol-ID proxy port cannot be empty or invalid in manual parent mode.";
                }
        }

        if ($post['dstatinterval'] != "") {
                if (!is_numeric($post['dstatinterval']) || $post['dstatinterval'] < 10 || $post['dstatinterval'] > 3600) {
                        $input_errors[] = "DSTATS timing must be a numeric value between 10 and 3600 seconds.";
                }
        }

    if (isset($post['src_type']) && isset($post['dst_type'])) {
        $src_type = strtolower(trim((string)$post['src_type']));
        $src_val = trim((string)($post['src_value'] ?? ''));
        $dst_type = strtolower(trim((string)$post['dst_type']));
        $dst_val = trim((string)($post['dst_value'] ?? ''));

        if ($src_type !== 'any' && $src_val === '') {
            $input_errors[] = "Source Value cannot be empty when Source Type is not Any.";
        }
        if ($dst_type !== 'any' && $dst_val === '') {
            $input_errors[] = "Destination Value cannot be empty when Destination Type is not Any.";
        }
        if ($src_type === 'ip' && $src_val !== '') {
            $tokens = preg_split('/[\s,;]+/', $src_val);
            foreach ($tokens as $tok) {
                $tok = ltrim(trim($tok), '$');
                if ($tok === '') {
                    continue;
                }
                $is_valid_range = preg_match('/^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$/', $tok);
                $is_valid_alias = function_exists('is_alias') && is_alias($tok);
                if (!is_ipaddrv4($tok) && !is_subnetv4($tok) && !$is_valid_range && !$is_valid_alias) {
                    $input_errors[] = "Source Value '{$tok}' is not a valid IPv4 address, CIDR subnet, IPv4 range (start-end), or Firewall Alias.";
                }
            }
        }
        if ($dst_type === 'ip' && $dst_val !== '') {
            $tokens = preg_split('/[\s,;]+/', $dst_val);
            foreach ($tokens as $tok) {
                $tok = ltrim(trim($tok), '$');
                if ($tok === '') {
                    continue;
                }
                $is_valid_range = preg_match('/^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$/', $tok);
                $is_valid_alias = function_exists('is_alias') && is_alias($tok);
                if (!is_ipaddrv4($tok) && !is_subnetv4($tok) && !$is_valid_range && !$is_valid_alias) {
                    $input_errors[] = "Destination Value '{$tok}' is not a valid IPv4 address, CIDR subnet, IPv4 range (start-end), or Firewall Alias.";
                }
            }
        }
    }

        // check that the proxy port does not clash with WebGUI
        $port = ($settings['filterports'] ? $settings['filterports'] : 8080);
    $port = $post['filterports'] ? $post['filterports'] : $port;
    $webgui_port = $config['system']['webgui']['port'];
    if (($config['system']['webgui']['port'] == "") && ($config['system']['webgui']['protocol'] == "http")) {
                $webgui_port = 80;
        }
        if (($config['system']['webgui']['port'] == "") && ($config['system']['webgui']['protocol'] == "https")) {
                $webgui_port = 443;
        }
        if (($post['transparent_proxy'] != 'on') && ($port == $webgui_port)) {
                $input_errors[] = "You can not run Kontrol-ID on the same port as the Kontrol WebGUI";
        }
        unset($port, $webgui_port);
    if ($post['transparent_proxy'] == 'on') {
                if (empty($post['transparent_active_interface'])) {
                        $input_errors[] = "You must select at least one interface under 'Transparent Proxy Interface(s)' when 'Transparent HTTP Proxy' is enabled.";
        } else {
                        // allow HTTPS/SSL Interception only on interfaces where Squid is actually running to keep configuration sane
                        $a_ifaces = $post['interface'] ?: array();
                        $s_ifaces = $post['transparent_active_interface'];
                        foreach ($s_ifaces as $s_iface) {
                                if (!bp_in_array($s_iface, $a_ifaces)) {
                                        $err_iface = convert_friendly_interface_to_friendly_descr($s_iface);
                                        $input_errors[] = "'Transparent proxy Interface(s)' may only contain interfaces also selected in 'Proxy Interface(s)' above. '{$err_iface}' is not valid.";
                                        unset($err_iface);
                                }
                        }
                        unset($a_ifaces, $s_ifaces, $s_iface);
                }
        }


    foreach ($post as $key => $value) {
        if (preg_match("/^(name|description)$/", $key) && $value == "") {
            $input_errors[] = "{$key} could not be empty.";
        } else if ($key == "name" && $value == "sample") {
            $input_errors[] = "{$value} cannot be used as name.";
        } else if ($key == "name" && preg_match("/\W/", $value)) {
            $input_errors[] = "{$value} cannot be used as name. Use only a-z 0-9 characters";
        } else if ($key == "name" && !isValidXmlElementName($value)){
            $input_errors[] = "{$value} cannot be used as name. It does not comply with the XML tag naming conventions";
        } else if ($key == "group_options") {
            /* Phrase filtering was retired from the Kontrol package, so a new
             * group must only reference ACL types still exposed by the GUI. */
            $acls = array("site", "url", "extension", "header", "content", "search");
            foreach ($acls as $gacl) {
                if (!bp_array_key_exists($gacl . "acl", $post)) {
                    $input_errors[] = ucfirst($gacl) . " must have at least one ACL assigned.";
                }
            }
        } else if (empty($value)) {
            continue;
        } else if ($key == "freq" && (!preg_match("/^\d+(h|m|d)$/", $value) || $value == 0)) {
            $input_errors[] = "A valid number with a time reference is required for the field 'Update Frequency'";
        }
    }

    /* Names are references in the generated Kontrol-ID configuration.  Keep
     * them unique within their own ACL/group type, while allowing the same
     * conventional name (for example Default) in different ACL types. */
    $name = trim((string)($post['name'] ?? ''));
    $package_name = (string)($pkg['name'] ?? '');
    $cloneable_lists = e2guardian_cloneable_lists();
    if ($name !== '' && isset($cloneable_lists[$package_name])) {
        $items = config_get_path("installedpackages/{$package_name}/config", array());
        $current_id = (isset($id) && is_numeric($id)) ? (int)$id : -1;
        foreach ((array)$items as $item_id => $item) {
            if ((int)$item_id === $current_id || !is_array($item)) {
                continue;
            }
            if (strcasecmp($name, trim((string)($item['name'] ?? ''))) === 0) {
                $input_errors[] = sprintf(
                    "Another %s named '%s' already exists. Names must be unique within this list.",
                    $cloneable_lists[$package_name]['label'],
                    $name
                );
                break;
            }
        }
    }
}

function isValidXmlElementName($elementName)
{
    try {
        new DOMElement($elementName);
    } catch (DOMException $e) {
        return false;
    }
    return true;
}

function e2guardian_php_install_command() {
    if (file_exists(KONTROL_ID_ENGINE_BINARY)) {
        @chmod(KONTROL_ID_ENGINE_BINARY, 0755);
    }
    $rc_script = E2GUARDIAN_RCDIR . '/e2guardian.sh';
    if (!KONTROL_ID_POLICY_MODE && file_exists(E2GUARDIAN_PKGDIR . '/e2guardian_rc.template')) {
        @copy(E2GUARDIAN_PKGDIR . '/e2guardian_rc.template', $rc_script);
        @chmod($rc_script, 0755);
    }
    echo "Reading installed Blacklist categories...\n";
    require_once(E2GUARDIAN_WWWDIR . "/e2guardian.php");
    read_lists(false, "Reading installed Blacklist categories...");
    echo "Blacklist categories loaded, continuing package config sync.\n";
    sync_package_e2guardian("no", true);
    e2guardian_start("no", false, true);
    clear_subsystem_dirty('e2guardian');
}

function e2guardian_php_deinstall_command() {
    global $config, $g;

    echo "Remove modified xml files...\n";
    $e2gxmls = array("users", "ips");
    foreach ($e2gxmls as $e2gxml) {
        unlink_if_exists(E2GUARDIAN_PKGDIR . "/e2guardian_{$e2gxml}.xml");
    }
    echo "Removing package crons...\n";
        $crons = array("/bin/sh " . E2GUARDIAN_BINDIR . "/e2g_watchdog.sh", //robotman3000 - Leave this until the branch to the v5 gui
                        E2GUARDIAN_BINDIR . "/php -q " . E2GUARDIAN_WWWDIR . "/e2guardian_scheds.php",
                        E2GUARDIAN_BINDIR . "/freshclam",
                        E2GUARDIAN_BINDIR . "/php " . E2GUARDIAN_WWWDIR . "/e2guardian.php fetch_blacklist",
                        E2GUARDIAN_BINDIR . "/php " . E2GUARDIAN_WWWDIR . "/e2guardian_ldap.php",
                        E2GUARDIAN_BINDIR . "/php -q " . E2GUARDIAN_WWWDIR . "/e2guardian_logrotate.php");
    foreach ($crons as $cron_cmd) {
        e2g_check_cron($cron_cmd, "remove");
    }

    echo "Stopping services and removing rc scripts...\n";
    e2g_stop_watchdog_processes();
    $ecmds = array("e2guardian squid parent" => E2GUARDIAN_RCDIR . "/e2parent.sh",
               "e2guardian" => E2GUARDIAN_RCDIR . "/e2guardian.sh");
    foreach ($ecmds as $einfo => $ecmd) {
        if (file_exists($ecmd)) {
            log_error("stopping $einfo..");
            mwexec("$ecmd stop");
            unlink($ecmd);
        }
    }

    // Do NOT delete base configs, storyboards, plugins, or *.sample files from E2GUARDIAN_ETCDIR.
    // In pfSense/FreeBSD, package deinstall is invoked on every upgrade and reinstall;
    // wiping ETCDIR destroys files installed by the base e2guardian package.

    clear_subsystem_dirty('e2guardian');
}

function e2guardian_package_version() {
    return '0.9.4';
}

function e2guardian_export_sections($include_identity = true) {
    $sections = array(
        'e2guardian', 'e2guardianconfig', 'e2guardianblacklist',
        'e2guardianldap', 'e2guardiancontentacl', 'e2guardianfileacl', 'e2guardiangroups', 'e2guardianheaderacl',
        'e2guardianlimits', 'e2guardianlog', 'e2guardiansearchacl',
        'e2guardiansiteacl', 'e2guardianurlacl', 'e2guardianusers', 'e2guardianips', 'e2guardiangateways'
    );
    if ($include_identity) {
        $sections[] = 'kontrolid';
        $sections[] = 'kontrolidsync';
        $sections[] = 'kontrolidstations';
    }
    return $sections;
}

function e2guardian_is_assoc_array(array $array) {
    if (array() === $array) {
        return false;
    }

    return array_keys($array) !== range(0, count($array) - 1);
}

function e2guardian_normalize_payload($value) {
    if (!is_array($value)) {
        return $value;
    }

    $normalized = array();
    foreach ($value as $key => $item) {
        $normalized[$key] = e2guardian_normalize_payload($item);
    }

    if (e2guardian_is_assoc_array($normalized)) {
        ksort($normalized, SORT_NATURAL);
    }

    return $normalized;
}

function e2guardian_xml_append_item(DOMDocument $document, DOMElement $parent, $key, $value) {
    $item = $document->createElement('item');
    $item->setAttribute('key', (string)$key);

    if (is_array($value)) {
        $item->setAttribute('type', 'array');
        foreach ($value as $subkey => $subvalue) {
            e2guardian_xml_append_item($document, $item, $subkey, $subvalue);
        }
    } elseif (is_bool($value)) {
        $item->setAttribute('type', 'bool');
        $item->appendChild($document->createTextNode($value ? '1' : '0'));
    } elseif (is_int($value)) {
        $item->setAttribute('type', 'int');
        $item->appendChild($document->createTextNode((string)$value));
    } elseif (is_float($value)) {
        $item->setAttribute('type', 'float');
        $item->appendChild($document->createTextNode((string)$value));
    } elseif (is_null($value)) {
        $item->setAttribute('type', 'null');
    } else {
        $item->setAttribute('type', 'string');
        $item->appendChild($document->createCDATASection((string)$value));
    }

    $parent->appendChild($item);
}

function e2guardian_xml_parse_item(SimpleXMLElement $item) {
    $type = (string)($item['type'] ?? 'string');

    if ($type === 'array') {
        $data = array();
        foreach ($item->item as $subitem) {
            $key = (string)$subitem['key'];
            $key = ctype_digit($key) ? intval($key) : $key;
            $data[$key] = e2guardian_xml_parse_item($subitem);
        }
        return $data;
    }

    $value = (string)$item;
    if ($type === 'bool') {
        return in_array(strtolower($value), array('1', 'true', 'yes', 'on'), true);
    }
    if ($type === 'int') {
        return (int)$value;
    }
    if ($type === 'float') {
        return (float)$value;
    }
    if ($type === 'null') {
        return null;
    }

    return $value;
}

function e2guardian_export_settings_xml() {
    global $config;

    $document = new DOMDocument('1.0', 'UTF-8');
    $document->formatOutput = true;

    $root = $document->createElement('kontrol_id_export');
    $root->setAttribute('schema_version', '1');
    $document->appendChild($root);

    $root->appendChild($document->createElement('package', 'kontrol-id'));
    $root->appendChild($document->createElement('package_version', e2guardian_package_version()));
    $root->appendChild($document->createElement('created_at', date('c')));

    $sections = $document->createElement('installedpackages_sections');
    $root->appendChild($sections);

    $signature_sections = array();
    $signature_checksums = array();
    foreach (e2guardian_export_sections() as $section_name) {
        $section_node = $document->createElement('section');
        $section_node->setAttribute('name', $section_name);

        $payload = $config['installedpackages'][$section_name] ?? array();
        // The native XML parser represents empty package nodes as ''. Keep
        // their checksum consistent with the empty section parsed on import.
        if ($payload === '' || $payload === null) { $payload = array(); }
        /* WPAD ownership markers describe files and service records on this
         * appliance. Export the policy and PAC, but never transfer claims over
         * another node's local DHCP/DNS objects or filesystem. */
        if ($section_name === 'kontrolid' && is_array($payload['config'][0] ?? null)) {
            foreach (array('wpad_file_owned', 'wpad_dhcp_ownership', 'wpad_dns_ownership') as $local_field) {
                unset($payload['config'][0][$local_field]);
            }
        }
        $normalized = e2guardian_normalize_payload($payload);
        $payload_checksum = hash('sha256', json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $section_node->setAttribute('checksum_sha256', $payload_checksum);

        foreach ($payload as $key => $value) {
            e2guardian_xml_append_item($document, $section_node, $key, $value);
        }

        $sections->appendChild($section_node);
        $signature_sections[$section_name] = $normalized;
        $signature_checksums[$section_name] = $payload_checksum;
    }

    $signature_payload = json_encode(array(
        'schema_version' => '1',
        'package' => 'kontrol-id',
        'package_version' => e2guardian_package_version(),
        'sections' => $signature_sections,
        'checksums' => $signature_checksums
    ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

    $root->appendChild($document->createElement('checksum_sha256', hash('sha256', $signature_payload)));

    return $document->saveXML();
}

function e2guardian_import_settings_xml($xml_contents, &$input_errors = array()) {
    global $config;

    libxml_use_internal_errors(true);
    $xml = simplexml_load_string((string)$xml_contents);
    if ($xml === false) {
        $input_errors[] = gettext('Invalid XML: unable to parse import file.');
        foreach (libxml_get_errors() as $xml_error) {
            $message = trim((string)$xml_error->message);
            if ($message !== '') {
                $input_errors[] = sprintf(gettext('XML parser error: %s'), $message);
            }
        }
        libxml_clear_errors();
        return false;
    }

    if (!in_array($xml->getName(), array('kontrol_id_export', 'e2guardian_export'), true)) {
        $input_errors[] = gettext('Invalid import file: unsupported root element.');
        return false;
    }

    $schema_version = (string)($xml['schema_version'] ?? '');
    $package_name = (string)($xml->package ?? '');
    $package_version = (string)($xml->package_version ?? '');
    $file_checksum = strtolower(trim((string)($xml->checksum_sha256 ?? '')));

    if ($schema_version !== '1') {
        $input_errors[] = sprintf(gettext('Unsupported schema version: %s.'), $schema_version);
    }
    if (!in_array($package_name, array('kontrol-id', 'e2guardian'), true)) {
        $input_errors[] = gettext('Invalid import file: package marker is not Kontrol-ID.');
    }
    if (!preg_match('/^\d+\.\d+\.\d+$/', $package_version)) {
        $input_errors[] = gettext('Invalid or missing package version marker.');
    } elseif (version_compare($package_version, e2guardian_package_version(), '>')) {
        $input_errors[] = sprintf(
            gettext('This backup was created by a newer Kontrol-ID configuration format (%s). Upgrade the package before importing it.'),
            $package_version
        );
    }
    if (!isset($xml->installedpackages_sections->section)) {
        $input_errors[] = gettext('No valid installedpackages sections were found in the import file.');
    }
    if ($file_checksum === '' || !preg_match('/^[a-f0-9]{64}$/', $file_checksum)) {
        $input_errors[] = gettext('Missing or invalid file checksum.');
    }
    if (!empty($input_errors)) {
        return false;
    }

    $expected_sections = e2guardian_export_sections($package_name !== 'e2guardian');
    $pending_sections = array();
    $signature_sections = array();
    $signature_checksums = array();
    $found_sections = array();

    foreach ($xml->installedpackages_sections->section as $section) {
        $section_name = (string)$section['name'];
        if ($section_name === '') {
            $input_errors[] = gettext('Import file has a section without a name attribute.');
            continue;
        }
        if (!in_array($section_name, $expected_sections, true)) {
            $input_errors[] = sprintf(gettext('Unexpected section in import file: %s.'), $section_name);
            continue;
        }

        $section_data = array();
        foreach ($section->item as $item) {
            $key = (string)$item['key'];
            if ($key === '') {
                $input_errors[] = sprintf(gettext('Section %s has an item without key.'), $section_name);
                continue;
            }
            $key = ctype_digit($key) ? intval($key) : $key;
            $section_data[$key] = e2guardian_xml_parse_item($item);
        }

        $normalized = e2guardian_normalize_payload($section_data);
        $computed_checksum = hash('sha256', json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $stored_checksum = strtolower(trim((string)($section['checksum_sha256'] ?? '')));
        if ($stored_checksum === '' || !preg_match('/^[a-f0-9]{64}$/', $stored_checksum)) {
            $input_errors[] = sprintf(gettext('Section %s has missing or invalid checksum.'), $section_name);
            continue;
        }
        if (!hash_equals($stored_checksum, $computed_checksum)) {
            $input_errors[] = sprintf(gettext('Section %s checksum mismatch. The file may be corrupted or tampered.'), $section_name);
            continue;
        }

        $pending_sections[$section_name] = $section_data;
        $signature_sections[$section_name] = $normalized;
        $signature_checksums[$section_name] = $stored_checksum;
        $found_sections[] = $section_name;
    }

    // Station metadata did not exist in older schema-1 Kontrol-ID exports.
    $missing_sections = array_diff($expected_sections, array_unique($found_sections), array('kontrolidstations'));
    if (!empty($missing_sections)) {
        $input_errors[] = sprintf(gettext('Import file is incomplete. Missing sections: %s.'), implode(', ', $missing_sections));
    }

    $signature_payload = json_encode(array(
        'schema_version' => '1',
        'package' => $package_name,
        'package_version' => $package_version,
        'sections' => $signature_sections,
        'checksums' => $signature_checksums
    ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $computed_file_checksum = hash('sha256', $signature_payload);

    if (!hash_equals($file_checksum, $computed_file_checksum)) {
        $input_errors[] = gettext('File checksum mismatch. The import file is invalid or corrupted.');
    }

    if (isset($pending_sections['kontrolidstations'])) {
        try {
            require_once(__DIR__ . '/kontrol_id_station_identity.inc');
            $station_records = $pending_sections['kontrolidstations']['config'] ?? array();
            kontrol_id_station_validate_records($station_records);
        } catch (Throwable $error) { $input_errors[] = $error->getMessage(); }
    }
    if (!empty($input_errors)) {
        return false;
    }

    foreach ($expected_sections as $section_name) {
        if ($section_name === 'kontrolidstations' && !isset($pending_sections[$section_name])) { continue; }
        $config['installedpackages'][$section_name] = $pending_sections[$section_name] ?? array();
    }

    return true;
}




function e2guardian_do_xmlrpc_sync($sync_to_ip, $port, $protocol, $username, $password, $synctimeout = 30) {
    global $config, $g;

    if ($username == "" || $password == "" || $sync_to_ip == "" || $port == "" || $protocol == "") {
        log_error("[Kontrol-ID] A required XMLRPC sync parameter (username, password, replication target, port or protocol) is empty ... aborting pkg sync");
        return;
    }

    $xmlrpc_sync_neighbor = $sync_to_ip;
        if ($config['system']['webgui']['protocol'] != "") {
                $synchronizetoip  = $config['system']['webgui']['protocol'];
                $synchronizetoip .= "://";
        if ($protocol == "") {
                    $protocol = $config['system']['webgui']['protocol'];
            }
        }

        /* if port is empty lets rely on the protocol selection */
        if ($port == "") {
                if ($config['system']['webgui']['protocol'] == "http") {
                        $port = "80";
                } else {
                        $port = "443";
                }
        }

        $synchronizetoip .= $sync_to_ip;

    /* Commands to reload Squid settings on the destination sync host. */
   $execcmd  = "require_once('" . E2GUARDIAN_PKGDIR . "/e2guardian.inc');\n";
    $execcmd .= "sync_package_e2guardian('yes');\n";
    $execcmd .= "e2guardian_start('yes');";

     /* xml will hold the sections to sync */
        log_error("Include Kontrol-ID configuration");
    $elements = e2guardian_export_sections();

        $xml = array();
    foreach ($elements as $element) {
        $xml[$element] = $config['installedpackages'][$element];
    }

    // since 2.4 xmlrpc cannot encode NULL objects/arrays..
    foreach($xml as $xmlkey => $xmlvalue) {
        if (gettype($xmlvalue) == "NULL") {
            $xml[$xmlkey] = array();
        }
    }
    $synctimeout = intval($synctimeout);
    $rpc_client = new pfsense_xmlrpc_client();
    $rpc_client->setConnectionData($sync_to_ip, $port, $username, $password, $protocol);
    $resp = $rpc_client->xmlrpc_method('merge_installedpackages_section', $xml, $synctimeout);
    $resp = $rpc_client->xmlrpc_exec_php($execcmd, $synctimeout);

}



?>
