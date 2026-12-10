<?php
/**
 * Synthetic clean fixture: ordinary WordPress-theme-shaped code.
 *
 * Exercises the paths that most often cause false positives - request
 * sanitising, escaping, a whitelist of allowed actions, and a call through a
 * variable - without any of them actually being dangerous.
 */

function theme_sanitize_text($value) {
    return wp_strip_all_tags(trim((string) $value));
}

function theme_render_shortcode($atts) {
    $atts = shortcode_atts(array('title' => '', 'class' => 'widget'), $atts);
    $title = esc_html($atts['title']);
    $class = sanitize_html_class($atts['class']);
    return sprintf('<div class="%s">%s</div>', $class, $title);
}

add_shortcode('theme_widget', 'theme_render_shortcode');
