# Applied by `make build-asset-files` after `cargo anypoint config-gen` (cargo-anypoint 1.9.0 template).
# The generated init formats the RAW policy configuration (sensitive values included) into its parse
# error. Rewrite that error to category/line/column only. POSIX sed (BSD + GNU), no in-place flag.
# Handles both layouts: raw config-gen output (args on one line) and rustfmt output (one arg per line).
s/"Failed to parse configuration '{}'\. Cause: {}",/"Failed to parse configuration (value withheld). Cause: {:?} at line {} column {}",/
s/String::from_utf8_lossy(abi\.get_configuration()), err$/err.classify(), err.line(), err.column()/
/String::from_utf8_lossy(abi\.get_configuration()),$/{
s/String::from_utf8_lossy(abi\.get_configuration()),$/err.classify(),/
n
s/^\([[:space:]]*\)err$/\1err.line(),\
\1err.column()/
}
