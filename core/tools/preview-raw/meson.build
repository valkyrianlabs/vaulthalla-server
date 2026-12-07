# vaulthalla-preview-raw: camera RAW stills with LibRaw (Debian: libraw-dev; LGPL-2.1 or CDDL-1.0, linked
# dynamically). Optional (meson feature `preview_raw`); shipped in the vaulthalla-preview-media package. The daemon
# never links LibRaw.

preview_raw_opt = get_option('preview_raw')
# include_type 'system': libraw.pc adds -I<includedir>/libraw, and its headers are not ours to make warning-clean.
libraw_dep = dependency('libraw', required: preview_raw_opt, include_type: 'system')

if libraw_dep.found()
    preview_raw_helper = executable(
        'vaulthalla-preview-raw',
        files('main.cpp'),
        include_directories: helper_inc,
        link_with: helper_common_lib,
        dependencies: [seccomp_dep, libraw_dep],
        override_options: helper_sanitize,
        install: true,
        install_dir: helper_dir,
    )
else
    message('preview_raw: LibRaw not found, vaulthalla-preview-raw is not built')
endif
