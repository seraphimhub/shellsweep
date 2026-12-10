<?php
/**
 * Synthetic test fixture. Not a real web shell.
 *
 * It reproduces the shape of the classic eval-of-decoded-payload shell so the
 * detection rules can be exercised: an encoded literal, a decompression call,
 * and eval on the result. The payload constant is inert text, not executable
 * code, and nothing here is ever executed by the test suite.
 */
$payload = 'ZGVmIG5vdF9yZWFsKCk6IHJldHVybiAnZml4dHVyZSc=';
$decoded = base64_decode($payload);
$inflated = gzinflate($decoded);
eval($inflated);
