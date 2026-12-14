// Example rules for shellsweep[yara]. These are inert signatures written for
// this repository; they contain no shell payload.
rule php_request_exec {
    meta:
        description = "PHP request value sits next to a command call"
        author = "shellsweep examples"
        reference = "https://example.invalid/yara/php-request-exec"
        severity = "high"
    strings:
        $get = "$_GET" ascii
        $sys = "system(" ascii
    condition:
        all of them
}

rule example_panel_marker {
    meta:
        description = "Example file-manager marker"
        author = "shellsweep examples"
        reference = "https://example.invalid/yara/panel"
        weight = 30
    strings:
        $marker = "FilesMan" ascii nocase
    condition:
        $marker
}
