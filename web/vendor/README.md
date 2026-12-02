# Vendored packages

## `codelib-web-0.1.3.tgz`

The browser host kit the page runs on: the pinned jco (1.42.0, its code generator
`@bytecodealliance/jco-transpile` 0.24.0) with its patches to jco's output (`codelib-web
transpile`), the event loop the patched output runs on (`codelib-web/loop`), virtual WASI 0.2
and 0.3 over a `World` (`codelib-web/wasi`, `codelib-web/worlds`), the loader
(`codelib-web/load`), the Worker runner (`codelib-web/worker`) and the list of its browser
modules (`codelib-web browser-files`, which the build copies next to the page). `package.json` installs it
from here (`"codelib-web": "file:vendor/codelib-web-0.1.3.tgz"`), so a clone builds without
reaching any registry for it.

| | |
|---|---|
| Source | <https://github.com/backkem/codelib>, directory `web`, commit `882f39472b410e5f1d15f63845f1364011220cec` ("web: 0.1.3, long runs no longer keep every stream and future") |
| Built with | `npm ci && npm pack` in that directory; the release of tag `web-v0.1.3` attaches a pack of the same commit (packing one commit again gives the same bytes: checked for 0.1.2) |
| SHA-256 | `153b3f5292c8af289a030b78471156102b95e45890af348f106f11ccdec2b2ef` |
| npm integrity | recorded in `package-lock.json` |
| Licence | MIT |

The kit documents its patches and the jco defects behind them in the package itself
(`node_modules/codelib-web/docs/jco-patches.md` after `npm ci`). 0.1.3 adds the patches that
free what jco 1.42.0 kept for the life of an instance: every copy's buffer, every stream and
future, and the ends the host held (its section F); before them a page's Worker grew with its
devices' stream traffic.

A new kit version gets a new file name: replace the tarball, update `package.json`, regenerate
the lockfile (`npm install`) and update this table.
