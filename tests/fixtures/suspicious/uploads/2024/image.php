<?php
/**
 * Synthetic test fixture. Not a real web shell.
 *
 * Mimics a request-parameter command runner: the parameter is read from the
 * query string and handed to a command function. Present only so the taint
 * heuristic and the untrusted-directory context check have something to match.
 */
$action = $_GET['action'];
system($action);
