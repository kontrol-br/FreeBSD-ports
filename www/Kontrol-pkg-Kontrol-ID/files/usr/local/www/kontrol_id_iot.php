<?php
require_once('guiconfig.inc');
require_once('/usr/local/pkg/kontrol_id.inc');
$title = 'IoT & Industrial/Office Devices';
$pgtitle = array('Services', 'Kontrol-ID', $title);
$errors = array();
$edit = (string)($_GET['edit'] ?? '');
$form = array();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
	try {
		kontrol_id_iot_save($_POST);
		header('Location: /kontrol_id_iot.php?saved=1', true, 303);
		exit;
	} catch (Throwable $error) {
		$errors[] = $error->getMessage();
		$edit = (string)($_POST['original'] ?? '');
		$form = $_POST;
	}
}
$settings = kontrol_id_get_settings();
$rows = kontrol_id_iot_rows($settings);
$active = kontrol_id_iot_active($settings);
if (!$form && $edit !== '') {
	foreach ($rows as $row) { if ($row['ip'] === $edit) { $form = $row; break; } }
}
$h = static fn($s) => htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$revision = hash('sha256', $settings['iot_devices']);
$interfaces = kontrol_id_iot_interfaces($settings);
$groups = array_keys(kontrol_id_e2guardian_group_options());
include('head.inc');
display_top_tabs(kontrol_id_tabs('iot'));
if ($errors) { print_input_errors($errors); }
if (isset($_GET['saved'])) { print_info_box('Device registry saved.', 'success'); }
?>
<style>
#device .panel-body { padding: 14px 16px; }
#device .device-fields { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px 16px; }
#device .device-fields label { display: block; margin: 0 0 4px; }
#device .device-fields .form-control { width: 100%; min-width: 0; height: 34px; margin: 0; }
#device .device-description { grid-column: span 2; }
#device .device-actions { margin-top: 14px; }
@media (max-width: 767px) {
	#device .device-fields { grid-template-columns: minmax(0, 1fr); }
	#device .device-description { grid-column: auto; }
}
</style>
<div class="panel panel-default"><div class="panel-heading"><h2 class="panel-title">Registered devices</h2></div>
<div class="panel-body">Reserve the device's IPv4 address in DHCP or assign it statically. Registration identifies web traffic that reaches the proxy and applies the selected policy group.
Devices without proxy or PAC support need transparent interception on their network. In explicit mode, the registration applies only to connections the device sends to the proxy.
Active devices on the selected interface skip WinRM and Access Portal login on the standard proxy.
Group policies and firewall restrictions still apply. Registration does not grant direct Internet access.
The dedicated mobile proxy still requires portal login.</div>
<div class="table-responsive"><table class="table table-striped table-condensed">
<thead><tr><th>Device ID</th><th>Reserved IPv4</th><th>Interface / VLAN</th><th>Policy group</th><th>Description</th><th>Status</th><th>Actions</th></tr></thead><tbody>
<?php if (!$rows): ?><tr><td colspan="7">No devices registered.</td></tr><?php endif; ?>
<?php foreach ($rows as $row): ?><tr><td><?=$h($row['name'])?></td><td><?=$h($row['ip'])?></td>
<td><?=$h($interfaces[$row['interface']] ?? $row['interface'])?></td><td><?=$h($row['group'])?></td>
<td><?=$h($row['description'] ?? '')?></td><td><?=isset($active[$row['ip']])?'Active':'Inactive'?></td>
<td><form method="post" class="form-inline"><input type="hidden" name="revision" value="<?=$revision?>">
<input type="hidden" name="original" value="<?=$h($row['ip'])?>">
<a class="btn btn-default btn-xs" href="?edit=<?=rawurlencode($row['ip'])?>#device">Edit</a>
<button class="btn btn-danger btn-xs" name="delete" type="submit">Remove</button></form></td></tr><?php endforeach; ?>
</tbody></table></div></div>
<form method="post" id="device"><input type="hidden" name="revision" value="<?=$revision?>">
<input type="hidden" name="original" value="<?=$h($edit)?>">
<div class="panel panel-default"><div class="panel-heading"><h2 class="panel-title"><?=$edit !== ''?'Edit device':'Add device'?></h2></div>
<div class="panel-body"><div class="device-fields"><div><label for="device-name">Device ID</label>
<input class="form-control" id="device-name" name="name" required maxlength="63" value="<?=$h($form['name'] ?? '')?>" placeholder="camera-recepcao"></div>
<div><label for="device-ip">Reserved IPv4</label>
<input class="form-control" id="device-ip" name="ip" required value="<?=$h($form['ip'] ?? '')?>"></div>
<div><label for="device-interface">Interface / VLAN</label>
<select class="form-control" id="device-interface" name="interface" required><option value="">Select interface</option>
<?php foreach ($interfaces as $key=>$label): ?><option value="<?=$h($key)?>" <?=($form['interface'] ?? '')===$key?'selected':''?>><?=$h($label)?></option><?php endforeach; ?>
</select></div><div><label for="device-policy">Policy group</label>
<select class="form-control" id="device-policy" name="group" required><option value="">Select group</option>
<?php foreach ($groups as $group): ?><option value="<?=$h($group)?>" <?=($form['group'] ?? '')===$group?'selected':''?>><?=$h($group)?></option><?php endforeach; ?>
</select></div><div class="device-description"><label for="device-description">Description</label>
<input class="form-control" id="device-description" name="description" maxlength="160" value="<?=$h($form['description'] ?? '')?>"></div></div>
<div class="device-actions"><button type="submit" name="save" class="btn btn-primary">Save</button>
<?php if ($edit !== ''): ?><a class="btn btn-default" href="/kontrol_id_iot.php">Cancel</a><?php endif; ?>
</div></div></div></form>
<?php include('foot.inc');
