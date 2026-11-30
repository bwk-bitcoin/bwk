# List the fuzz targets.
targets:
    cargo +nightly fuzz list

# Run one fuzz target for `seconds` seconds on `jobs` processes (all CPUs by default).
fuzz target seconds jobs=num_cpus():
    cargo +nightly fuzz run --jobs {{jobs}} {{target}} -- -max_total_time={{seconds}}

# Run every fuzz target for `seconds` seconds each on `jobs` processes, stop on the first crash.
fuzz-all seconds jobs=num_cpus():
    #!/usr/bin/env sh
    set -eu
    for target in $(cargo +nightly fuzz list); do
        echo "=== fuzzing $target for {{seconds}}s ==="
        if ! cargo +nightly fuzz run --jobs {{jobs}} "$target" -- -max_total_time={{seconds}}; then
            echo "!!! crash in $target, artifact in fuzz/artifacts/$target/" >&2
            exit 1
        fi
    done

# Remove the fuzz build artifacts.
clean:
    cargo clean --manifest-path fuzz/Cargo.toml
