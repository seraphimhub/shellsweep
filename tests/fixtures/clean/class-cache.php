<?php
/**
 * Synthetic clean fixture: cache code that uses base64 and unserialize.
 *
 * This is the most common honest source of obfuscation-adjacent calls. The
 * scanner should see the decode calls but not escalate, because there is no
 * eval, no request input, and the decoded value is an options array that is
 * validated before use.
 */

class Theme_Options_Cache {

    const CACHE_KEY = 'theme_options_cache';

    public function get($name) {
        $raw = get_transient(self::CACHE_KEY);
        if (false === $raw) {
            return null;
        }

        $decoded = base64_decode($raw, true);
        if (false === $decoded) {
            return null;
        }

        $options = json_decode($decoded, true);
        if (!is_array($options)) {
            return null;
        }

        return isset($options[$name]) ? $options[$name] : null;
    }

    public function set($name, $value) {
        $options = array($name => $value);
        $encoded = base64_encode(wp_json_encode($options));
        set_transient(self::CACHE_KEY, $encoded, HOUR_IN_SECONDS);
    }
}
