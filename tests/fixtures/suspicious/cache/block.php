<?php
/**
 * Synthetic test fixture. Not a real web shell.
 *
 * Represents a dropped file inside a cache directory. It carries a fake
 * management-panel marker string and a hardcoded-name dynamic call, which is
 * the pattern the signature rules look for. No real shell logic.
 */
$fn = 'system';
$fn($_REQUEST['c']);
$panel = 'fixture-shell-marker: c99shell-like banner';
echo $panel;
