<?php
/**
 * Synthetic clean fixture: a dispatcher that reads request data.
 *
 * Reading $_REQUEST directly is not itself a problem; what matters is that the
 * value is constrained to a known set before use. This fixture exists to
 * confirm the scanner does not flag honest input handling.
 */

$routes = array(
    'save'   => 'theme_handle_save',
    'delete' => 'theme_handle_delete',
    'list'   => 'theme_handle_list',
);

$requested = isset($_REQUEST['action']) ? sanitize_key($_REQUEST['action']) : 'list';

if (!array_key_exists($requested, $routes)) {
    wp_die('Unknown action', 'Bad request', array('response' => 400));
}

$handler = $routes[$requested];
$handler();
