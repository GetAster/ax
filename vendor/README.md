# Documentation build dependency

`getaster-docs-0.1.0.tgz` is the unpublished `@getaster/docs` 0.1.0 package
prepared by Aster UI. It contains the shared static builder, browser controls,
styles, logo, licensed fonts and their notices. It has no Rust build dependency.

SHA-256: `3be72496a5d620f57dfd42159cbf5cd6cdb30fd31652c150f483f3e8f9b4f1d1`.

The source package is `packages/docs` in Aster UI. The tarball is vendored so
this checkout can build its docs without a sibling repository or unpublished
registry dependency. Replace it with an exact registry version when published.
