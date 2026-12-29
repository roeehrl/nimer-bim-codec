# Contributing to `nimer-bim-codec`

Contributions are welcome under the **Apache License, Version 2.0** (`LICENSE`).

## 1. Developer Certificate of Origin (DCO 1.1)

By submitting a pull request or patch, you certify the following Developer
Certificate of Origin (Version 1.1) by adding a `Signed-off-by:` line to your
commit message:

> Developer Certificate of Origin
> Version 1.1
>
> By making a contribution to this project, I certify that:
>
> (a) The contribution was created in whole or in part by me and I have the
>     right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my
>     knowledge, is covered under an appropriate open source license and I have
>     the right under that license to submit that work with modifications,
>     whether created in whole or in part by me, under the same open source
>     license (unless I am permitted to submit under a different license), as
>     indicated in the file; or
>
> (c) The contribution was provided directly to me by some other person who
>     certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are public
>     and that a record of the contribution (including all personal information
>     I submit with it, including my sign-off) is maintained indefinitely and
>     may be redistributed consistent with this project or the open source
>     license(s) involved.

## 2. Repository Standards

1. **Permissive Dependencies Only**: Dependencies must use permissive
   OSI-approved licenses compatible with `Apache-2.0` (e.g. `MIT`, `Apache-2.0`,
   `BSD-3-Clause`).
2. **Synthetic Test Fixtures Only**: Do not commit third-party, proprietary, or
   customer binary files (`.rvt`, `.rfa`, `.rte`, `.dwg`, `.dxf`, `.ifc`, `.glb`).
   All automated tests must construct inputs synthetically in code.
3. **Checks Before Pull Requests**:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   ```
