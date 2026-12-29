<?php
/**
 * Plugin Name: MPX Installer
 * Description: Turn it on once. It brings the MPX Site plugin in from GitHub, checks the file and puts it on the Plugins page. Delete it afterward.
 * Version: 1.0.0
 * Requires PHP: 7.4
 * Author: MPX
 */
if (!defined('ABSPATH')) exit;
function mpx_installer_run() {
    if (!current_user_can('install_plugins')) return 'Only an administrator can do this.';
    if (is_dir(WP_PLUGIN_DIR . '/mpx-site')) return 'MPX Site is already here.';
    ignore_user_abort(true); if (function_exists('set_time_limit')) @set_time_limit(600); // phpcs:ignore
    foreach (['class-wp-upgrader', 'plugin', 'file', 'misc'] as $i) require_once ABSPATH . "wp-admin/includes/$i.php";
    $b = 'https://raw.githubusercontent.com/kitkatmpx/plong-updates/getmpx/'; $j = json_decode((string) wp_remote_retrieve_body(wp_remote_get($b . 'mpx-site.json', ['timeout' => 20])), true);
    if (empty($j['file']) || !preg_match('/^mpx-site-[\d.]+\.zip$/', $j['file']) || empty($j['sha256'])) return 'Could not read the list of versions.';
    $f = download_url($b . $j['file'], 300); if (is_wp_error($f)) return $f->get_error_message();
    if (!hash_equals($j['sha256'], hash_file('sha256', $f))) { wp_delete_file($f); return 'The file did not arrive whole, so nothing was installed.'; }
    $sk = new Automatic_Upgrader_Skin(); $u = new Plugin_Upgrader($sk); $r = $u->install($f); if (file_exists($f)) wp_delete_file($f);
    return $r === true ? 'MPX Site ' . $j['version'] . ' is installed. Activate it below.' : 'It did not install. ' . (is_wp_error($r) ? $r->get_error_message() : implode(' ', array_map('wp_strip_all_tags', $sk->get_upgrade_messages())));
}
register_activation_hook(__FILE__, function () { update_option('mpx_installer_msg', mpx_installer_run(), false); });
register_deactivation_hook(__FILE__, function () { delete_option('mpx_installer_msg'); });
add_action('admin_notices', function () { $m = get_option('mpx_installer_msg'); if ($m && current_user_can('install_plugins')) echo '<div class="notice notice-info"><p><strong>MPX Installer:</strong> ' . esc_html($m) . '</p></div>'; });
