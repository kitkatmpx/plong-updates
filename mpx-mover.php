<?php
/**
 * Plugin Name: MPX Mover
 * Description: Copies one site out of an old WordPress network into this empty WordPress: orders, clients, logins, plugins and files. The old site is only read, never changed.
 * Version: 1.0.0
 * Requires PHP: 7.4
 * Author: MPX
 */
if (!defined('ABSPATH')) exit;
define('MPXM_FROM', apply_filters('mpxm_from', defined('MPXM_TEST_FROM') ? MPXM_TEST_FROM : 'https://getmpx.com'));
define('MPXM_TMP', 'mpxm_'); define('MPXM_Q', 'mpxmq'); define('MPXM_STAGE', WP_CONTENT_DIR . '/mpxm');
function mpxm_keys() { $k = get_option('mpxm_keys'); if (!is_array($k)) { $s = sodium_crypto_sign_keypair(); $b = sodium_crypto_box_keypair(); $k = ['s' => base64_encode($s), 'b' => base64_encode($b)]; add_option('mpxm_keys', $k, '', false); } return $k; }
function mpxm_public() { $k = mpxm_keys(); return [base64_encode(sodium_crypto_sign_publickey(base64_decode($k['s']))), base64_encode(sodium_crypto_box_publickey(base64_decode($k['b'])))]; }
function mpxm_ask($q) {
    $k = mpxm_keys(); $q['t'] = time(); $j = wp_json_encode($q); $s = sodium_crypto_sign_detached('mpx-move|' . $j, sodium_crypto_sign_secretkey(base64_decode($k['s']))); $why = '';
    for ($i = 0; $i < 3; $i++) {
        if ($i) sleep(2); $r = wp_remote_post(MPXM_FROM . '/wp-admin/admin-ajax.php?action=mpx_move', ['timeout' => 100, 'redirection' => 0, 'sslverify' => !defined('MPXM_TEST_FROM'), 'user-agent' => 'MPX Mover', 'headers' => ['Accept' => 'application/octet-stream'], 'body' => ['q' => $j, 's' => base64_encode($s)]]);
        if (is_wp_error($r)) { $why = $r->get_error_message(); continue; } $b = wp_remote_retrieve_body($r); $c = wp_remote_retrieve_response_code($r);
        if (strncmp($b, 'MPXM1', 5) !== 0) { $why = 'The old site answered ' . $c . ': ' . substr(wp_strip_all_tags($b), 0, 160); continue; }
        $n = unpack('N', substr($b, 5, 4))[1]; $key = sodium_crypto_box_seal_open(substr($b, 9, $n), base64_decode($k['b'])); $o = 9 + $n; if ($key === false) { $why = 'Key does not fit.'; break; }
        $p = openssl_decrypt(substr($b, $o + 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($b, $o, 12), substr($b, $o + 12, 16)); if ($p === false) { $why = 'The answer did not arrive whole.'; continue; }
        return unserialize(gzuncompress($p), ['allowed_classes' => false]); // phpcs:ignore
    } return new WP_Error('mpxm', $why ?: 'No answer.');
}
/* ---- addresses: the old address becomes this one, also inside WordPress's packed settings, where every length has to stay right ---- */
function mpxm_ctx($set = null) { static $c; if ($set) $c = $set; return $c; }
function mpxm_swap_text($v) {
    $c = mpxm_ctx(); if (stripos($v, $c['host']) !== false || ($c['net'] && stripos($v, $c['net']) !== false)) {
        $v = preg_replace_callback('~(https?:)?(//|\\\\/\\\\/|%2F%2F)(?:www\.)?' . preg_quote($c['host'], '~') . '(?![A-Za-z0-9\-]|\.[A-Za-z0-9])~i', function ($m) use ($c) { return ($m[1] ? $c['scheme'] . ':' : '') . $m[2] . $c['to']; }, $v);
        if ($c['net'] && $c['net'] !== $c['host']) $v = preg_replace_callback('~(https?:)?(//|\\\\/\\\\/|%2F%2F)(?:www\.)?' . preg_quote($c['net'], '~') . '(?=(?:/|\\\\/|%2F)wp-content)~i', function ($m) use ($c) { return ($m[1] ? $c['scheme'] . ':' : '') . $m[2] . $c['to']; }, $v);
    }
    if (strpos($v, $c['abs']) !== false) $v = str_replace($c['abs'], wp_normalize_path(ABSPATH), $v); $e = str_replace('/', '\/', $c['abs']); if (strpos($v, $e) !== false) $v = str_replace($e, str_replace('/', '\/', wp_normalize_path(ABSPATH)), $v);
    return $v;
}
function mpxm_swap($v, $lvl = 0) {
    $c = mpxm_ctx(); if (!is_string($v) || $v === '' || (stripos($v, $c['host']) === false && strpos($v, $c['abs']) === false && strpos($v, str_replace('/', '\/', $c['abs'])) === false && (!$c['net'] || stripos($v, $c['net']) === false))) return $v;
    if ($lvl < 6 && preg_match('/^(?:[aOC]:\d+:|s:\d+:")/', $v) && preg_match('/[;}]\s*$/', $v)) { $x = mpxm_packed($v, $lvl); if ($x !== null) return $x; $GLOBALS['mpxm_odd'] = (isset($GLOBALS['mpxm_odd']) ? $GLOBALS['mpxm_odd'] : 0) + 1; return $v; }
    return mpxm_swap_text($v);
}
function mpxm_packed($v, $lvl) {
    $i = 0; $n = strlen($v); $o = '';
    while ($i < $n) {
        if (preg_match('/\G(?:N;|b:[01];|i:-?\d+;|d:[^;"]+;|a:\d+:\{|\}|[rR]:\d+;|\s+$)/', $v, $m, 0, $i)) { $o .= $m[0]; $i += strlen($m[0]); continue; }
        if (preg_match('/\Gs:(\d+):"/', $v, $m, 0, $i)) { $a = $i + strlen($m[0]); $l = (int) $m[1]; if (substr($v, $a + $l, 2) !== '";') return null; $s = mpxm_swap(substr($v, $a, $l), $lvl + 1); $o .= 's:' . strlen($s) . ':"' . $s . '";'; $i = $a + $l + 2; continue; }
        if (preg_match('/\GO:(\d+):"([^"]+)":\d+:\{/', $v, $m, 0, $i)) { $o .= $m[0]; $i += strlen($m[0]); continue; }
        return null;
    } return $o;
}
/* ---- the steps ---- */
function mpxm_st($s = null) { if ($s !== null) { update_option('mpxm_state', $s, false); return $s; } $s = get_option('mpxm_state'); return is_array($s) ? $s : ['step' => 'new']; }
function mpxm_db($sql) { global $wpdb; $r = mysqli_query($wpdb->dbh, $sql); if ($r === false) throw new Exception('Database: ' . mysqli_error($wpdb->dbh) . ' | ' . substr($sql, 0, 160)); return $r; } // phpcs:ignore
function mpxm_esc($v) { global $wpdb; return $v === null ? 'NULL' : "'" . mysqli_real_escape_string($wpdb->dbh, $v) . "'"; } // phpcs:ignore
function mpxm_begin() { global $wpdb; $wpdb->suppress_errors(true); mpxm_db("SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO'"); mpxm_db('SET SESSION foreign_key_checks=0'); $i = get_option('mpxm_info'); if (is_array($i)) mpxm_ctx(['host' => preg_replace('/^www\./', '', wp_parse_url($i['home'], PHP_URL_HOST)) . (wp_parse_url($i['home'], PHP_URL_PORT) ? ':' . wp_parse_url($i['home'], PHP_URL_PORT) : ''), 'net' => $i['net'] ? preg_replace('/^www\./', '', wp_parse_url($i['net'], PHP_URL_HOST)) : '', 'abs' => rtrim($i['abs'], '/') . '/', 'to' => preg_replace('#^https?://#', '', home_url()), 'scheme' => wp_parse_url(home_url(), PHP_URL_SCHEME)]); return $i; }
function mpxm_short($t, $i) { if ($t === $i['users']) return 'users'; if ($t === $i['usermeta']) return 'usermeta'; return substr($t, strlen($i['prefix'])); }
function mpxm_skip_top() { return ['cache', 'upgrade', 'upgrade-temp-backup', 'uploads', 'plugins', 'themes', 'advanced-cache.php', 'object-cache.php', 'db.php', 'sunrise.php', 'debug.log', 'index.php', 'blogs.dir', 'mpxm', 'wflogs', 'endurance-page-cache', 'error_log', 'mu-plugins']; }
function mpxm_step() {
    global $wpdb; $i = mpxm_begin(); $s = mpxm_st(); $t0 = microtime(true); $T = $wpdb->prefix;
    if ($s['step'] === 'new') {
        $i = mpxm_ask(['a' => 'info']); if (is_wp_error($i)) throw new Exception($i->get_error_message()); if (empty($i['tables'][$i['users']])) throw new Exception('No logins in the list.'); update_option('mpxm_info', $i, false);
        $roots = ['plugins', 'themes', ltrim(substr($i['uploads'], strlen($i['content'])), '/')]; foreach ($i['top'] as $d => $k) if ($k === 'd' && !in_array($d, mpxm_skip_top(), true) && !preg_match('/backup|ai1wm|updraft|siteground|cache/i', $d)) $roots[] = (string) $d;
        mpxm_st(['step' => 'ready', 'roots' => $roots]); return ['msg' => 'Connected. ' . count($i['tables']) . ' tables. Look it over, then press Start the copy.', 'stop' => 1];
    }
    if ($s['step'] === 'ready') {
        foreach ($wpdb->get_col("SHOW TABLES LIKE 'mpxm\\_%'") as $t) mpxm_db("DROP TABLE `$t`");
        mpxm_db('DROP TABLE IF EXISTS `' . MPXM_Q . '`'); mpxm_db('CREATE TABLE `' . MPXM_Q . '` (id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, k CHAR(1) NOT NULL, h CHAR(32) NOT NULL, p TEXT NOT NULL, sz BIGINT NOT NULL DEFAULT 0, mt BIGINT NOT NULL DEFAULT 0, pos BIGINT NOT NULL DEFAULT 0, done TINYINT NOT NULL DEFAULT 0, UNIQUE KEY h (h), KEY w (k,done,id)) DEFAULT CHARSET=utf8mb4');
        foreach ($s['roots'] as $r) mpxm_add('d', $r);
        $s['step'] = 'rows'; $s['ti'] = 0; $s['cur'] = null; $s['got'] = []; $s['odd'] = 0; mpxm_st($s); return ['msg' => 'Starting with the database.'];
    }
    $names = array_keys($i['tables']);
    if ($s['step'] === 'rows') {
        while (microtime(true) - $t0 < 18) {
            if ($s['ti'] >= count($names)) { $s['step'] = 'fix'; mpxm_st($s); return ['msg' => 'All ' . count($names) . ' tables copied.']; }
            $t = $names[$s['ti']]; $d = $i['tables'][$t]; $sh = mpxm_short($t, $i); $tt = MPXM_TMP . $sh;
            if ($s['cur'] === null) {
                $c = str_replace(['`' . $t . '`', '`' . $i['prefix']], ['`' . $tt . '`', '`' . MPXM_TMP], $d['create']); $c = preg_replace('/ENGINE=MyISAM/i', 'ENGINE=InnoDB', $c); $c = preg_replace('/ROW_FORMAT=\w+/i', '', $c);
                mpxm_db("DROP TABLE IF EXISTS `$tt`"); mpxm_db($c); $s['cur'] = ['after' => '-1', 'from' => 0, 'n' => 0]; if ($d['int']) $s['cur']['after'] = '-9000000000000000000';
            }
            $q = ['a' => 'rows', 'table' => $t, 'limit' => 3000]; if ($d['int']) $q += ['pk' => $d['pk'][0], 'after' => $s['cur']['after']]; else $q += ['order' => $d['pk'], 'from' => $s['cur']['from']];
            $r = mpxm_ask($q); if (is_wp_error($r)) throw new Exception($sh . ': ' . $r->get_error_message()); $GLOBALS['mpxm_odd'] = 0;
            mpxm_db('START TRANSACTION'); $n = mpxm_insert($tt, $sh, $r['rows'], $d['bin'], $i, $T); $c = count($r['rows']); $s['cur']['n'] += $n[0]; $s['cur']['from'] += $c; if ($c && $d['int']) $s['cur']['after'] = (string) $r['rows'][$c - 1][$d['pk'][0]]; $s['odd'] += $GLOBALS['mpxm_odd'];
            if (!$r['more'] || !$c) { $s['got'][$sh] = [$s['cur']['from'], $s['cur']['n'], $d['n']]; $s['ti']++; $s['cur'] = null; } mpxm_st($s); mpxm_db('COMMIT');
        } $t = isset($names[$s['ti']]) ? mpxm_short($names[$s['ti']], $i) : ''; return ['msg' => 'Database: table ' . min($s['ti'] + 1, count($names)) . ' of ' . count($names) . ($t ? " ($t)" : '')];
    }
    if ($s['step'] === 'fix') { $s['notes'] = mpxm_fix($i, $T); $s['step'] = 'dirs'; mpxm_st($s); return ['msg' => 'Logins and settings lined up. Listing the files.']; }
    if ($s['step'] === 'dirs') {
        while (microtime(true) - $t0 < 18) {
            $D = $wpdb->get_results('SELECT id, p FROM `' . MPXM_Q . "` WHERE k='d' AND done=0 ORDER BY id LIMIT 150", ARRAY_A); if (!$D) { $s['step'] = 'files'; mpxm_st($s); return ['msg' => 'File list ready.']; } // phpcs:ignore
            $r = mpxm_ask(['a' => 'dirs', 'dirs' => array_column($D, 'p')]); if (is_wp_error($r)) throw new Exception('Files: ' . $r->get_error_message()); if (!$r) throw new Exception('Files: nothing came back.'); $ins = [];
            foreach ($D as $d) { if (!isset($r[$d['p']])) continue; foreach ($r[$d['p']]['d'] as $x) if (!mpxm_skip_dir("{$d['p']}/$x")) $ins[] = ['d', "{$d['p']}/$x", 0, 0]; foreach ($r[$d['p']]['f'] as $x => $m) { $p = "{$d['p']}/$x"; $w = mpxm_skip_file($p, $m[0]); $ins[] = [$w ? 's' : 'f', $p, $m[0], $m[1]]; } }
            mpxm_db('START TRANSACTION'); foreach (array_chunk($ins, 400) as $ch) mpxm_db('INSERT IGNORE INTO `' . MPXM_Q . '` (k,h,p,sz,mt) VALUES ' . implode(',', array_map(function ($x) { return "('{$x[0]}','" . md5($x[1]) . "'," . mpxm_esc((string) $x[1]) . ',' . (int) $x[2] . ',' . (int) $x[3] . ')'; }, $ch)));
            $ids = []; foreach ($D as $d) if (isset($r[$d['p']])) $ids[] = (int) $d['id']; mpxm_db('UPDATE `' . MPXM_Q . '` SET done=1 WHERE id IN (' . implode(',', $ids) . ')'); mpxm_db('COMMIT');
        } return ['msg' => 'Listing files: ' . number_format((int) $wpdb->get_var('SELECT COUNT(*) FROM `' . MPXM_Q . "` WHERE k='f'"))]; // phpcs:ignore
    }
    if ($s['step'] === 'files') {
        while (microtime(true) - $t0 < 18) {
            $F = $wpdb->get_results('SELECT id, p, sz, pos, mt FROM `' . MPXM_Q . "` WHERE k IN ('f','x') AND done=0 ORDER BY id LIMIT 400", ARRAY_A); if (!$F) { $s['step'] = 'check'; mpxm_st($s); return ['msg' => 'All files are here.']; } // phpcs:ignore
            $ask = []; $sum = 0; $by = []; foreach ($F as $f) { $ask[] = [$f['p'], (int) $f['pos']]; $by[$f['p']] = $f; $sum += max(0, $f['sz'] - $f['pos']); if ($sum > 8000000) break; }
            $r = mpxm_ask(['a' => 'get', 'files' => $ask]); if (is_wp_error($r)) throw new Exception('Files: ' . $r->get_error_message()); if (!$r) throw new Exception('Files: nothing came back.'); $ok = []; $bad = [];
            foreach ($r as $x) {
                list($p, $from, $z, $mt, $data) = $x; if (!isset($by[$p]) || !mpxm_safe($p)) continue; $id = (int) $by[$p]['id']; if ($z < 0) { $bad[] = $id; continue; }
                $to = MPXM_STAGE . '/' . $p; if (!wp_mkdir_p(dirname($to))) throw new Exception('Could not make a folder for ' . $p); $h = fopen($to, $from ? 'r+b' : 'wb'); if (!$h) throw new Exception('Could not write ' . $p); if ($from) fseek($h, $from); $w = $data === '' ? 0 : fwrite($h, $data); fclose($h); if ($w !== strlen($data)) throw new Exception('Disk full? ' . $p); // phpcs:ignore
                if ($from + $w >= $z) { @touch($to, $mt); $ok[] = $id; mpxm_db('UPDATE `' . MPXM_Q . '` SET sz=' . (int) $z . ' WHERE id=' . $id . ' AND sz<>' . (int) $z); } else mpxm_db('UPDATE `' . MPXM_Q . '` SET pos=' . (int) ($from + $w) . ' WHERE id=' . $id); // phpcs:ignore
            }
            if ($ok) mpxm_db('UPDATE `' . MPXM_Q . '` SET done=1 WHERE id IN (' . implode(',', $ok) . ')'); if ($bad) mpxm_db('UPDATE `' . MPXM_Q . '` SET done=2 WHERE id IN (' . implode(',', $bad) . ')');
        } $c = $wpdb->get_row('SELECT SUM(done>0) a, COUNT(*) b, SUM(IF(done>0,sz,pos)) c, SUM(sz) d FROM `' . MPXM_Q . "` WHERE k IN ('f','x')", ARRAY_A); return ['msg' => 'Files: ' . number_format($c['a']) . ' of ' . number_format($c['b']) . ' (' . size_format($c['c']) . ' of ' . size_format($c['d']) . ')']; // phpcs:ignore
    }
    if ($s['step'] === 'check') { $s['report'] = mpxm_report($i, $s); $s['step'] = 'final'; mpxm_st($s); return ['msg' => 'Checked. Read the result, then press Put it in place.', 'stop' => 1]; }
    if ($s['step'] === 'final') return mpxm_final($i, $s, $T);
    return ['msg' => 'Done.', 'stop' => 1];
}
function mpxm_safe($p) { return $p !== '' && $p[0] !== '/' && !preg_match('#(^|/)\.\.(/|$)|\0|\\\\#', $p); }
function mpxm_add($k, $p, $sz = 0) { mpxm_db('INSERT IGNORE INTO `' . MPXM_Q . "` (k,h,p,sz) VALUES ('$k','" . md5($p) . "'," . mpxm_esc($p) . ',' . (int) $sz . ')'); }
function mpxm_skip_dir($p) { return !mpxm_safe($p) || preg_match('#^plugins/(siteground-migrator|mpx-mover|worker|multisite-clone-duplicator)$|/(node_modules|\.git|\.svn)$|^uploads/.*/(cache|siteground-migrator[^/]*)$#', $p); }
/* code has no business among the pictures, so it stays behind and is listed */
function mpxm_skip_file($p, $z) { if (!mpxm_safe($p)) return true; if (strpos($p, 'uploads/') === 0 && preg_match('/\.(php\d*|phtml|phar|pht|cgi|pl|py|sh|suspected)(\.|$)/i', basename($p)) && !($z < 120 && basename($p) === 'index.php')) return true; return (bool) preg_match('#(^|/)(error_log|\.DS_Store)$#', $p); }
function mpxm_insert($tt, $sh, $rows, $bin, $i, $T) {
    $n = 0; if (!$rows) return [0]; $b = $i['prefix']; $base = $i['base']; $cols = array_keys($rows[0]); $head = "INSERT INTO `$tt` (`" . implode('`,`', $cols) . '`) VALUES '; $buf = []; $len = 0; $isbin = array_flip($bin); $extra = []; $up = ltrim(substr($i['uploads'], strlen($i['content'])), '/');
    foreach ($rows as $r) {
        if ($sh === 'options' && $b !== $T && strpos($r['option_name'], $b) === 0) $r['option_name'] = $T . substr($r['option_name'], strlen($b));
        if ($sh === 'options' && strpos($r['option_name'], '_transient_') !== false && preg_match('/^_(site_)?transient_/', $r['option_name'])) continue;
        if ($sh === 'usermeta' && $i['multi']) {
            $k = (string) $r['meta_key']; if ($b !== $base && strpos($k, $b) === 0) $r['meta_key'] = $T . substr($k, strlen($b));
            elseif (preg_match('/^' . preg_quote($base, '/') . '\d+_/', $k) || ($b !== $base && in_array($k, [$base . 'capabilities', $base . 'user_level', $base . 'user-settings', $base . 'user-settings-time'], true)) || in_array($k, ['session_tokens', 'primary_blog', 'source_domain'], true)) continue;
            elseif ($b !== $base && strpos($k, $base) === 0) $r['meta_key'] = 'oldnet_' . $k;
        } elseif ($sh === 'usermeta' && $r['meta_key'] === 'session_tokens') continue;
        $v = []; foreach ($cols as $c) { $x = $r[$c]; if ($x === null) $v[] = 'NULL'; elseif (isset($isbin[$c])) $v[] = $x === '' ? "''" : '0x' . bin2hex($x); else { if (!($sh === 'posts' && $c === 'guid') && strlen($x) > 9) { $x = mpxm_swap($x); if (strpos($x, 'uploads') !== false && preg_match_all('#wp-content\\\\?/uploads\\\\?/([A-Za-z0-9_\-./\\\\%]+\.(?:jpe?g|png|gif|webp|svg|pdf|mp4|webm|mp3|avif|docx?|xlsx?|zip|css|woff2?|ttf|ico))#i', $x, $mm)) foreach ($mm[1] as $f) { $f = 'uploads/' . rawurldecode(str_replace('\\', '', $f)); if (strpos($f, $up . '/') !== 0 && strpos($f, 'uploads/sites/') !== 0) $extra[$f] = 1; } } $v[] = mpxm_esc($x); } }
        $x = '(' . implode(',', $v) . ')'; $buf[] = $x; $len += strlen($x); $n++; if ($len > 700000 || count($buf) >= 500) { mpxm_db($head . implode(',', $buf)); $buf = []; $len = 0; }
    } if ($buf) mpxm_db($head . implode(',', $buf)); foreach (array_keys($extra) as $f) if (mpxm_safe($f) && !mpxm_skip_file($f, 999)) mpxm_add('x', $f); return [$n];
}
function mpxm_opt($n) { global $wpdb; return $wpdb->get_var($wpdb->prepare('SELECT option_value FROM `' . MPXM_TMP . 'options` WHERE option_name=%s', $n)); } // phpcs:ignore
function mpxm_set($n, $v) { mpxm_db('INSERT INTO `' . MPXM_TMP . 'options` (option_name, option_value, autoload) VALUES (' . mpxm_esc($n) . ',' . mpxm_esc(maybe_serialize($v)) . ",'yes') ON DUPLICATE KEY UPDATE option_value=VALUES(option_value)"); }
function mpxm_fix($i, $T) {
    global $wpdb; $N = []; $O = MPXM_TMP . 'options'; $M = MPXM_TMP . 'usermeta'; $U = MPXM_TMP . 'users'; $up = ltrim(substr($i['uploads'], strlen($i['content'])), '/');
    if ($up !== 'uploads') { mpxm_set('upload_path', 'wp-content/' . $up); mpxm_set('upload_url_path', ''); }
    mpxm_set('siteurl', site_url()); mpxm_set('home', home_url()); mpxm_set('blog_public', '0'); mpxm_db("DELETE FROM `$O` WHERE option_name='rewrite_rules'");
    $a = maybe_unserialize(mpxm_opt('active_plugins')); $a = is_array($a) ? $a : []; $w = isset($i['sitemeta']['active_sitewide_plugins']) ? array_keys((array) maybe_unserialize($i['sitemeta']['active_sitewide_plugins'])) : []; $a = array_values(array_unique(array_merge($a, $w)));
    $a = array_values(array_filter($a, function ($p) { return !preg_match('#^(siteground-migrator|worker|multisite-clone-duplicator|mpx-mover)/#', $p); })); sort($a); mpxm_set('active_plugins', $a); $N['plugins'] = $a;
    $core = '/^(site_name|admin_email|admin_user_id|registration|upload_filetypes|blog_upload_space|fileupload_maxk|site_admins|allowedthemes|illegal_names|wpmu_upgrade_site|welcome_|first_|new_admin_email|siteurl|add_new_users|upload_space_check|subdomain_install|ms_files|user_count|blog_count|initial_db_version|active_sitewide|WPLANG|main_site|menu_items|registrationnotification|limited_email|banned_email|recently_activated|auth_|secure_auth|logged_in|nonce_|can_compress|_)/';
    $c = 0; foreach ($i['sitemeta'] as $k => $v) { if (preg_match($core, $k) || strlen($k) > 190) continue; mpxm_db("INSERT IGNORE INTO `$O` (option_name, option_value, autoload) VALUES (" . mpxm_esc($k) . ',' . mpxm_esc(mpxm_swap((string) $v)) . ",'no')"); $c++; } $N['netopts'] = $c;
    /* network administrators often have no role of their own on this site. Only our own addresses get one here; the rest are listed */
    $N['supers'] = []; foreach ((array) $i['supers'] as $l) {
        $u = $wpdb->get_row($wpdb->prepare("SELECT ID, user_email FROM `$U` WHERE user_login=%s", $l), ARRAY_A); if (!$u) continue; $cap = $wpdb->get_var($wpdb->prepare("SELECT meta_value FROM `$M` WHERE user_id=%d AND meta_key=%s", $u['ID'], $T . 'capabilities')); $has = $cap && strpos($cap, '"administrator"') !== false; $own = (bool) preg_match('/@getmpx\.com$/i', $u['user_email']); // phpcs:ignore
        if (!$has && $own) { mpxm_db("DELETE FROM `$M` WHERE user_id=" . (int) $u['ID'] . ' AND meta_key IN (' . mpxm_esc($T . 'capabilities') . ',' . mpxm_esc($T . 'user_level') . ')'); mpxm_db("INSERT INTO `$M` (user_id, meta_key, meta_value) VALUES (" . (int) $u['ID'] . ',' . mpxm_esc($T . 'capabilities') . ',' . mpxm_esc(serialize(['administrator' => true])) . '),(' . (int) $u['ID'] . ',' . mpxm_esc($T . 'user_level') . ",'10')"); } // phpcs:ignore
        $N['supers'][] = $l . ($has ? ' (administrator here already)' : ($own ? ' (made administrator here)' : ' (network administrator, NOT given a role here)'));
    } return $N;
}
function mpxm_report($i, $s) {
    global $wpdb; $R = []; $bad = []; $rows = 0; foreach ($s['got'] as $t => $g) { $rows += $g[0]; if ($g[0] < $g[2]) $bad[] = "$t: {$g[0]} of {$g[2]}"; if (!in_array($t, ['options', 'usermeta'], true)) { $c = (int) $wpdb->get_var('SELECT COUNT(*) FROM `' . MPXM_TMP . "$t`"); if ($c !== $g[0]) $bad[] = "$t: $c saved, {$g[0]} received"; } } // phpcs:ignore
    $R['rows'] = $rows; $R['tables'] = count($s['got']); $R['short'] = $bad; $R['packed_left'] = $s['odd']; $P = MPXM_TMP . 'posts'; $M = MPXM_TMP . 'usermeta'; $T = $wpdb->prefix;
    foreach ($wpdb->get_results("SELECT post_type t, post_status s, COUNT(*) n FROM `$P` WHERE post_type IN ('shop_order','shop_subscription','shop_order_refund','product','page','post','sfwd-courses','attachment') GROUP BY 1,2 ORDER BY 1,2", ARRAY_A) as $x) $R['posts'][$x['t']][$x['s']] = (int) $x['n']; // phpcs:ignore
    $R['users'] = (int) $wpdb->get_var('SELECT COUNT(*) FROM `' . MPXM_TMP . 'users`'); $R['roles'] = []; foreach ($wpdb->get_col($wpdb->prepare("SELECT meta_value FROM `$M` WHERE meta_key=%s", $T . 'capabilities')) as $c) foreach (array_keys((array) maybe_unserialize($c)) as $r) $R['roles'][$r] = (isset($R['roles'][$r]) ? $R['roles'][$r] : 0) + 1; // phpcs:ignore
    $R['admins'] = $wpdb->get_col($wpdb->prepare('SELECT u.user_login FROM `' . MPXM_TMP . "users` u JOIN `$M` m ON m.user_id=u.ID AND m.meta_key=%s WHERE m.meta_value LIKE '%%\"administrator\"%%'", $T . 'capabilities')); // phpcs:ignore
    $R['files'] = $wpdb->get_row('SELECT SUM(done=1) copied, SUM(done=2) gone, SUM(sz) bytes FROM `' . MPXM_Q . "` WHERE k IN ('f','x')", ARRAY_A); $R['kept_out'] = $wpdb->get_col('SELECT p FROM `' . MPXM_Q . "` WHERE k='s' LIMIT 200"); $R['gone'] = $wpdb->get_col('SELECT p FROM `' . MPXM_Q . "` WHERE done=2 AND k='f' LIMIT 50"); // phpcs:ignore
    $miss = []; $size = 0; $last = 0; while ($F = $wpdb->get_results('SELECT id, p, sz FROM `' . MPXM_Q . "` WHERE k IN ('f','x') AND done=1 AND id>$last ORDER BY id LIMIT 5000", ARRAY_A)) foreach ($F as $f) { $last = (int) $f['id']; $z = @filesize(MPXM_STAGE . '/' . $f['p']); if ($z === false || $z != $f['sz']) $miss[] = $f['p']; } $R['wrong_size'] = array_slice($miss, 0, 50); // phpcs:ignore
    $R['mu_left'] = $i['mu']; $R['plugins_missing'] = array_values(array_filter($s['notes']['plugins'], function ($p) { return !file_exists(MPXM_STAGE . '/plugins/' . $p); })); return $R;
}
function mpxm_quiet() { return <<<'PHP'
<?php
/* Plugin Name: MPX quiet mode
   Description: This is a copy. While this file is here it sends no emails, runs no timed jobs, takes no payments and tells no other service anything. Delete it when this site goes live. */
if (!defined('ABSPATH')) exit;
add_filter('pre_wp_mail', '__return_false', 999);
add_filter('pre_get_ready_cron_jobs', '__return_empty_array', 999);
add_filter('action_scheduler_allow_async_request_runner', '__return_false', 999);
add_filter('action_scheduler_queue_runner_concurrent_batches', '__return_zero', 999);
add_filter('automatic_updater_disabled', '__return_true', 999);
add_filter('woocommerce_available_payment_gateways', function ($g) { return is_admin() ? $g : []; }, 999);
add_filter('pre_http_request', function ($r, $a, $u) {
    $h = strtolower((string) wp_parse_url($u, PHP_URL_HOST)); if (preg_match('/(^|\.)wordpress\.org$|(^|\.)githubusercontent\.com$|(^|\.)github\.com$/', $h) || $h === strtolower((string) wp_parse_url(home_url(), PHP_URL_HOST))) return $r;
    return new WP_Error('mpx_quiet', 'Quiet mode: this copy does not talk to other services yet.');
}, 999, 3);
add_action('admin_notices', function () { echo '<div class="notice notice-info"><p><strong>Quiet mode is on.</strong> This copy sends no emails, takes no payments and runs no timed jobs until it goes live.</p></div>'; });

PHP;
}
/* whoever runs the move keeps their sign-in, under the next free number, so the result can be checked straight away */
function mpxm_keep_me($T) {
    global $wpdb; $u = wp_get_current_user(); if (!$u->ID) return; $U = MPXM_TMP . 'users'; $M = MPXM_TMP . 'usermeta'; if ($wpdb->get_var($wpdb->prepare("SELECT ID FROM `$U` WHERE user_login=%s", $u->user_login))) return; // phpcs:ignore
    /* older WordPress reads the sign-in differently, so this helper gets a fresh random password in the old style and a matching sign-in */
    require_once ABSPATH . WPINC . '/class-phpass.php'; $ph = (new PasswordHash(8, true))->HashPassword(wp_generate_password(40)); $ck = wp_parse_auth_cookie('', 'logged_in');
    if ($ck) foreach ([['logged_in', LOGGED_IN_COOKIE, [COOKIEPATH, SITECOOKIEPATH]], [is_ssl() ? 'secure_auth' : 'auth', is_ssl() ? SECURE_AUTH_COOKIE : AUTH_COOKIE, [PLUGINS_COOKIE_PATH, ADMIN_COOKIE_PATH]]] as $x) { $b = $u->user_login . '|' . $ck['expiration'] . '|' . $ck['token']; $v = $b . '|' . hash_hmac('sha256', $b, wp_hash($u->user_login . '|' . substr($ph, 8, 4) . '|' . $ck['expiration'] . '|' . $ck['token'], $x[0])); foreach (array_unique($x[2]) as $path) setcookie($x[1], $v, 0, $path, (string) COOKIE_DOMAIN, is_ssl(), true); }
    mpxm_db("INSERT INTO `$U` (user_login, user_pass, user_nicename, user_email, user_registered, display_name) VALUES (" . implode(',', array_map('mpxm_esc', [$u->user_login, $ph, $u->user_nicename, 'mover@' . preg_replace('/:.*/', '', mpxm_ctx()['to']), $u->user_registered, 'MPX Mover'])) . ')'); $id = (int) mysqli_insert_id($wpdb->dbh); // phpcs:ignore
    foreach ([$T . 'capabilities' => serialize(['administrator' => true]), $T . 'user_level' => '10', 'session_tokens' => maybe_serialize(get_user_meta($u->ID, 'session_tokens', true))] as $k => $v) mpxm_db("INSERT INTO `$M` (user_id, meta_key, meta_value) VALUES ($id," . mpxm_esc($k) . ',' . mpxm_esc($v) . ')'); // phpcs:ignore
}
/* everything is ready beside the empty site, so putting it in place is only renaming */
function mpxm_final($i, $s, $T) {
    global $wpdb; $old = WP_CONTENT_DIR . '/mpxm-old'; wp_mkdir_p($old); ignore_user_abort(true); if (function_exists('set_time_limit')) @set_time_limit(300); // phpcs:ignore
    require_once ABSPATH . 'wp-admin/includes/file.php'; WP_Filesystem(); global $wp_version; $core = '';
    if ($i['wp'] !== $wp_version && preg_match('/^\d+\.\d+(\.\d+)?$/', $i['wp'])) {
        $core = WP_CONTENT_DIR . '/mpxm-core'; if (!is_dir($core . '/wordpress/wp-includes')) { $z = defined('MPXM_TEST_CORE') ? MPXM_TEST_CORE : download_url('https://downloads.wordpress.org/release/wordpress-' . $i['wp'] . '.zip', 200); if (is_wp_error($z)) throw new Exception('WordPress ' . $i['wp'] . ': ' . $z->get_error_message()); $r = unzip_file($z, $core); if (!defined('MPXM_TEST_CORE')) wp_delete_file($z); if (is_wp_error($r)) throw new Exception('WordPress ' . $i['wp'] . ': ' . $r->get_error_message()); }
        if (!is_file($core . '/wordpress/wp-includes/version.php') || !is_file($core . '/wordpress/wp-admin/index.php')) throw new Exception('The WordPress files are not whole.');
    }
    if (!wp_mkdir_p(WPMU_PLUGIN_DIR) || file_put_contents(WPMU_PLUGIN_DIR . '/mpx-quiet.php', mpxm_quiet()) === false) throw new Exception('Could not turn on quiet mode.'); // phpcs:ignore
    $mv = function ($a, $b) use ($old) { if (file_exists($b)) { $k = $old . '/' . md5($b) . '-' . basename($b); if (!@rename($b, $k)) throw new Exception('Could not move ' . $b); } wp_mkdir_p(dirname($b)); if (!@rename($a, $b)) throw new Exception('Could not place ' . $b); }; // phpcs:ignore
    foreach (['plugins' => WP_PLUGIN_DIR, 'themes' => get_theme_root()] as $k => $to) foreach ((array) @scandir(MPXM_STAGE . "/$k") as $x) if ($x !== '.' && $x !== '..' && $x !== 'mpx-mover') $mv(MPXM_STAGE . "/$k/$x", "$to/$x"); // phpcs:ignore
    $up = ltrim(substr($i['uploads'], strlen($i['content'])), '/'); if (is_dir(MPXM_STAGE . "/$up")) $mv(MPXM_STAGE . "/$up", WP_CONTENT_DIR . "/$up");
    $merge = function ($a, $b) use (&$merge) { foreach ((array) @scandir($a) as $x) { if ($x === '.' || $x === '..') continue; if (is_dir("$a/$x") && is_dir("$b/$x")) $merge("$a/$x", "$b/$x"); elseif (!file_exists("$b/$x")) { wp_mkdir_p($b); @rename("$a/$x", "$b/$x"); } } }; foreach ((array) @scandir(MPXM_STAGE) as $x) if ($x !== '.' && $x !== '..' && $x !== 'plugins' && $x !== 'themes') $merge(MPXM_STAGE . "/$x", WP_CONTENT_DIR . "/$x"); // phpcs:ignore
    mpxm_keep_me($T);
    $rep = maybe_serialize(['report' => $s['report'], 'notes' => $s['notes'], 'when' => time(), 'T' => $T]); mpxm_db('INSERT INTO `' . MPXM_TMP . "options` (option_name, option_value, autoload) VALUES ('mpxm_report'," . mpxm_esc($rep) . ",'no') ON DUPLICATE KEY UPDATE option_value=VALUES(option_value)");
    foreach ($wpdb->get_col("SHOW TABLES LIKE 'mpxo\\_%'") as $t) mpxm_db("DROP TABLE `$t`"); $ren = []; $new = $wpdb->get_col("SHOW TABLES LIKE 'mpxm\\_%'");
    foreach ($wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($T) . '%')) as $t) if (strpos($t, 'mpx') !== 0) $ren[] = "`$t` TO `mpxo_" . substr($t, strlen($T)) . '`';
    foreach ($new as $t) $ren[] = "`$t` TO `$T" . substr($t, strlen(MPXM_TMP)) . '`'; mpxm_db('RENAME TABLE ' . implode(', ', $ren)); mpxm_db('DROP TABLE IF EXISTS `' . MPXM_Q . '`');
    $done = wp_json_encode(['success' => true, 'data' => ['msg' => 'In place. Sign in again with your login from the old site.', 'stop' => 1, 'done' => 1, 'to' => wp_login_url()]]);
    if ($core) { $w = "$core/wordpress"; foreach (['wp-admin', 'wp-includes'] as $d) { rename(ABSPATH . $d, "$old/$d"); rename("$w/$d", ABSPATH . $d); } foreach (glob("$w/*.php") as $f) if (basename($f) !== 'wp-config.php') copy($f, ABSPATH . basename($f)); } // phpcs:ignore
    if (function_exists('opcache_reset')) @opcache_reset(); while (ob_get_level()) ob_end_clean(); header('Content-Type: application/json'); echo $done; if (function_exists('fastcgi_finish_request')) fastcgi_finish_request(); if (!defined('MPXM_TEST_FROM')) usleep(1000); register_shutdown_function(function () {}); exit; // phpcs:ignore
}
/* ---- the screen ---- */
add_action('wp_ajax_mpxm', function () {
    if (!current_user_can('manage_options')) wp_send_json_error('Only an administrator can do this.', 403); check_ajax_referer('mpxm'); if (function_exists('set_time_limit')) @set_time_limit(280); wp_raise_memory_limit('admin'); // phpcs:ignore
    try { wp_send_json_success(mpxm_step()); } catch (Exception $e) { wp_send_json_error($e->getMessage()); }
});
add_action('admin_menu', function () { add_menu_page('MPX Mover', 'MPX Mover', 'manage_options', 'mpx-mover', 'mpxm_page', 'dashicons-migrate', 2); });
function mpxm_page() {
    $s = mpxm_st(); $p = mpxm_public(); $i = get_option('mpxm_info'); $L = ['new' => 'Connect to the old site', 'ready' => 'Start the copy', 'final' => 'Put it in place', 'done' => '']; $b = isset($L[$s['step']]) ? $L[$s['step']] : 'Carry on';
    echo '<div class="wrap"><h1>MPX Mover</h1><p>From <strong>' . esc_html(MPXM_FROM) . '</strong> to <strong>' . esc_html(home_url()) . '</strong>. The old site is only read.</p><p>Public keys (safe to share):</p><p><code id="ps">' . esc_html($p[0]) . '</code><br><code id="pb">' . esc_html($p[1]) . '</code></p>';
    if ($b) echo '<p><button class="button button-primary button-hero" id="go">' . esc_html($b) . '</button></p>'; echo '<p id="m" style="font-size:16px">Step: ' . esc_html($s['step']) . '</p>';
    if (is_array($i)) { $sum = $i; $sum['tables'] = array_map(function ($t) { return $t['n']; }, $i['tables']); $sum['sitemeta'] = array_keys($i['sitemeta']); echo '<h2>What the old site says</h2><pre style="white-space:pre-wrap;max-width:1100px">' . esc_html(wp_json_encode($sum, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre>'; }
    if (!empty($s['roots'])) echo '<h2>Folders to copy</h2><pre>' . esc_html(implode("\n", $s['roots'])) . '</pre>'; if (!empty($s['notes'])) echo '<h2>Lined up</h2><pre style="white-space:pre-wrap">' . esc_html(wp_json_encode($s['notes'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre>'; if (!empty($s['report'])) echo '<h2>Result</h2><pre style="white-space:pre-wrap">' . esc_html(wp_json_encode($s['report'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre>';
    echo '<script>(function(){var g=document.getElementById("go"),m=document.getElementById("m"),f=0;if(!g)return;function s(){var d=new FormData();d.append("action","mpxm");d.append("_ajax_nonce",' . wp_json_encode(wp_create_nonce('mpxm')) . ');fetch(ajaxurl,{method:"POST",body:d,credentials:"same-origin"}).then(function(r){return r.json()}).then(function(j){if(!j.success){m.textContent="Problem: "+j.data;if(++f<4)return setTimeout(s,4000);m.textContent="Stopped. "+j.data;g.disabled=false;return}f=0;m.textContent=j.data.msg;if(j.data.done){g.remove();return}if(j.data.stop)return location.reload();setTimeout(s,150)}).catch(function(e){m.textContent="Trying again: "+e.message;if(++f<6)setTimeout(s,5000);else{m.textContent="Stopped: "+e.message;g.disabled=false}})}g.onclick=function(){g.disabled=true;m.textContent="Working...";s()}})()</script></div>';
}
