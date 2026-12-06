# Third-party notices

pybbs is licensed under MIT OR Apache-2.0. Its wheels and source
distribution also contain code from the projects below, under their own
licenses. The license texts are in the `licenses/` directory.

| Project | Where it ends up | License | Text |
|---|---|---|---|
| [blst](https://github.com/supranational/blst) v0.3.17 | compiled into the extension module; sources in `extern/blst` of the sdist | Apache-2.0 | `licenses/blst-LICENSE` |
| [nanobind](https://github.com/wjakob/nanobind) 3.1.0 | compiled into the extension module | BSD-3-Clause | `licenses/nanobind-LICENSE` |
| [robin-map](https://github.com/Tessil/robin-map), bundled with nanobind | compiled into the extension module | MIT | `licenses/robin-map-LICENSE` |

Tools used only to build or test pybbs (scikit-build-core, doctest, libbbs,
pytest and others) are not part of any distributed file.
