- Filesystem cache: caching, evicting and looking up an entry use inverse indexes instead of walking every cached path, so
  their cost no longer grows with the number of files.
