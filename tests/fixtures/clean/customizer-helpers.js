/**
 * Synthetic clean fixture: JavaScript that documents PHP.
 *
 * The doc comment quotes a PHP snippet the way a handbook or an example in a
 * source comment does. An open tag mentioned in prose is not a dropped
 * payload, so the file must stay below the reporting threshold even though the
 * text contains "<?php".
 */

/**
 * Build the URL of a customizer screen for a given post.
 *
 * e.g. <a class="load-customize" href="<?php echo wp_customize_url(); ?>">Open Customizer</a>
 *
 * @param {number} postId Post to customize.
 * @return {string} Relative URL of the customize screen.
 */
function customizeUrl(postId) {
  return 'customize.php?post=' + encodeURIComponent(postId);
}

window.wp = window.wp || {};
window.wp.customizeHelpers = {customizeUrl: customizeUrl};
