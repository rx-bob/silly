# Native C quality checks

Silly uses the same clang-format and clang-tidy rules as Gander. CMake provides a
compilation database for these tools; Goose remains the application and test
build system.

Install CMake 3.24 or later, a C compiler, LLVM (clang-format and clang-tidy),
and the OpenSSL, libcurl and zlib development packages. Configure from the
repository root:

```sh
cmake -S . -B build/native-quality -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
```

Use a Makefiles or Ninja generator. CMake searches PATH and the standard
Homebrew LLVM directories for the tools. Override their paths with
`-DSILLY_CLANG_FORMAT=/path/to/clang-format` and
`-DSILLY_CLANG_TIDY=/path/to/clang-tidy` if necessary.

| Target | Purpose |
| --- | --- |
| `native-format` | Apply LLVM-based formatting in place |
| `native-format-check` | Check formatting without modifying files; fail on differences |
| `native-lint` | Run clang-tidy bug, readability, complexity and analyzer checks |
| `native-analyze` | Run only clang static analyzer checks |
| `silly-native-check` | Compile the C translation units without linking |

For example:

```sh
cmake --build build/native-quality --target native-format-check
cmake --build build/native-quality --target native-lint
cmake --build build/native-quality --target native-analyze
```

Compiler warnings are enabled by default. To explicitly enable the same warning set as Gander:

```sh
cmake -S . -B build/native-quality -DSILLY_NATIVE_WARNINGS=ON
cmake --build build/native-quality --target silly-native-check
```

This enables `-Wall -Wextra -Wpedantic -Wstrict-prototypes -Wshadow`.
Clang-tidy also uses these flags through the compilation database.

The tools cover first-party C in `native/`, `packages/`
and `tests/`. Vendor and generated build directories are outside the scope.
The Saul fixed-body and HTTP-framing drivers and backpressure proof fragments
are formatted but excluded from standalone compilation and clang-tidy because
their proof runners combine them with generated C and model-checker primitives.

Existing formatting and lint findings are reported, not automatically fixed.
