# FuzzTest Flags Reference

You can run the FuzzTest binary in different modes/configurations by providing
the following flags.

Purpose                                                           | Flag                                               | Value
:---------------------------------------------------------------- | :------------------------------------------------: | ----:
Run one or all (`*`) fuzz tests in fuzzing mode                   | `--fuzz=MySuite.MyTest` (or `*`)          | Fuzz test name or `*`
Replay corpus for one or all (`*`) fuzz tests                     | `--replay_corpus=MySuite.MyTest` (or `*`) | Fuzz test name or `*`
Bound duration of `--fuzz` or `--replay_corpus` | `--duration=T`                            | Duration
Run all fuzz tests in fuzzing mode for `T` duration               | `--fuzz_for=T`                            | Duration
Limit memory usage                                                | `--rss_limit_mb=123`                      | Mb
Limit time                                                        | `--time_limit_per_input=90s`              | Duration
Limit stack-trace                                                 | `--stack_limit_kb=123`                    | Kb
