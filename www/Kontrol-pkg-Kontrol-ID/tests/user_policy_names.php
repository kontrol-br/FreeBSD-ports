<?php
// DEV CLI only. Exercise the same validator as pkg_edit.php without saving config.
require_once('/etc/inc/config.inc');
require_once('/usr/local/pkg/e2guardian.inc');

function check_user_policy($ok, $name) {
    if (!$ok) { throw new RuntimeException($name); }
    echo "PASS $name\n";
}

$groups = [['name' => 'Staff'], ['name' => 'Guests']];
$post = [
    'staff' => "JoÃO\r\njoão\nKONTROL\\ALICE #Office PC\n#Keep CASE\nBOB@Realm",
    'guests' => "UnKnOwN\nunknown\nUnKnow\nunknow",
    'exceptionuserlist' => "Camera.01\nCAMERA.01\nAlice",
    'banneduserlist' => "CAMERA.01\nALICE\nalice",
];
$errors = [];
kid_validate_user_lists($post, $groups, $errors);
check_user_policy(!$errors, 'exception and ban can coexist');
check_user_policy($post['staff'] === "joão\nkontrol\\alice #Office PC\n#Keep CASE\nbob@realm",
    'lowercase accounts and preserve notes, domain separator and realm');
check_user_policy($post['guests'] === "unknown\nunknow", 'case variants merge, different spellings do not');
check_user_policy($post['exceptionuserlist'] === "camera.01\nalice" &&
    $post['banneduserlist'] === "camera.01\nalice", 'both lists retain normalized policy entries');
$once = $post;
kid_validate_user_lists($post, $groups, $errors);
check_user_policy($once === $post && !$errors, 'a second save is idempotent');
$post['guests'] .= "\nJoÃo #Another comment";
kid_validate_user_lists($post, $groups, $errors);
check_user_policy(count($errors) === 1, 'reject conflicting manual groups regardless of case');
