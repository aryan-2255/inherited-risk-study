# deps.dev compared with a real install

Each root installed today into an empty folder, read back with Syft. The root package itself and the installer's own packages (pip, setuptools) are left out.

| Root | deps.dev | Syft | Same name and version | Only in deps.dev | Only in Syft | Same name, other version |
|---|---|---|---|---|---|---|
| flask 3.1.3 | 6 | 6 | 6 | 0 | 0 | 0 |
| requests 2.34.2 | 4 | 4 | 3 | 0 | 0 | 1 |
| express 5.3.0 | 67 | 64 | 63 | 3 | 0 | 1 |
| axios 1.22.0 | 28 | 25 | 24 | 3 | 0 | 1 |

- requests: only in deps.dev -; only in Syft -; other version ["idna (deps.dev ['3.22.0'], installed ['3.22'])"]
- express: only in deps.dev ['async-function', 'async-generator-function', 'generator-function']; only in Syft -; other version ["get-intrinsic (deps.dev ['1.3.1'], installed ['1.3.0'])"]
- axios: only in deps.dev ['async-function', 'async-generator-function', 'generator-function']; only in Syft -; other version ["get-intrinsic (deps.dev ['1.3.1'], installed ['1.3.0'])"]
