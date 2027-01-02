# FuzzTest Flags Reference

You can run the FuzzTest binary in different modes/configurations by providing
the following flags.

Purpose                                                           | Flag                                               | Value
:---------------------------------------------------------------- | :------------------------------------------------: | ----:
Run one or all (`*`) fuzz tests in fuzzing mode                   | `--fuzz=MySuite.MyTest` (or `*`)          | Fuzz test name or `*`
Replay corpus for one or all (`*`) fuzz tests                     | `--replay_corpus=MySuite.MyTest` (or `*`) | Fuzz test name or `*`
Minimize corpus for a single fuzz test                            | `--minimize_corpus=MySuite.MyTest`        | Fuzz test name
Flat working corpus directory for a single fuzz test              | `--corpus_dir=/path/to/corpus`            | Directory path
Additional read-only seed corpus directories (with `--corpus_dir`) | `--seed_corpus_dirs=/dir1,/dir2` | Comma-separated paths
Format of files in `--corpus_dir` / seed dirs            | `--corpus_format=text`                    | `text`, `binary`, or `raw`
Bound duration of `--fuzz`, `--replay_corpus`, or `--minimize_corpus` | `--duration=T` | Duration
Run all fuzz tests in fuzzing mode for `T` duration               | `--fuzz_for=T`                            | Duration
Limit memory usage                                                | `--rss_limit_mb=123`                      | Mb
Limit time                                                        | `--time_limit_per_input=90s`              | Duration
Limit stack-trace                                                 | `--stack_limit_kb=123`                    | Kb

## Corpus Curation and Minimization

For checking a minimized corpus into source control (similar to libFuzzer's
working directory and `-merge=1`), use `--corpus_dir`,
`--seed_corpus_dirs`, `--corpus_format`, and
`--minimize_corpus`:

*   **Fuzz into a flat directory of SHA1-named files** (loading existing files
    and saving new coverage-increasing inputs):

    ```sh
    ./my_fuzz_test --fuzz=MySuite.MyTest \
      --corpus_dir=/path/to/corpus \
      --seed_corpus_dirs=/path/to/extra_seeds \
      --duration=60s
    ```

*   **Minimize a corpus from scratch** (start with an empty output directory;
    prefers smaller inputs covering the same features):

    ```sh
    mkdir -p /path/to/minimized_corpus
    ./my_fuzz_test --minimize_corpus=MySuite.MyTest \
      --corpus_dir=/path/to/minimized_corpus \
      --seed_corpus_dirs=/path/to/old_corpus,/path/to/extra_seeds
    ```

*   **Incrementally merge new inputs** into an existing corpus without deleting
    existing files:

    ```sh
    ./my_fuzz_test --minimize_corpus=MySuite.MyTest \
      --corpus_dir=/path/to/existing_corpus \
      --seed_corpus_dirs=/path/to/new_inputs
    ```

*   **Corpus file formats**: `text` (default) writes human-readable `FUZZTESTv1`
    files and `binary` writes compact `FUZZTESTv1b` files (both auto-detect
    either serialized format when reading). For fuzz tests taking a single
    string, `string_view`, or byte vector, pass `--corpus_format=raw`
    to read and write raw file bytes directly.
