# Generate Python bindings on macOS

Run the generator from the Rust repository root. It builds a release library for your Mac and uses UniFFI to generate its matching Python module. Set up the Rust dependencies first. [Build prerequisites](../../docs/book/src/guide/building.md)

```bash
./scripts/generate-python-bindings.sh
```

The generated module lives under `build/python/catbird_mls/`. To use it directly, place the matching dynamic library beside it and add that directory to Python’s import path.

```bash
case "$(uname -m)" in
  arm64) target=aarch64-apple-darwin ;;
  x86_64) target=x86_64-apple-darwin ;;
esac
cp "target/$target/release/libcatbird_mls.dylib" build/python/catbird_mls/
PYTHONPATH="$PWD/build/python/catbird_mls" python3 -c 'from catbird_mls import CatbirdMlsClient'
```

A successful import loads the generated interface and its native library together. For the platform callbacks a client needs, see the [native integration guide](../../docs/book/src/guide/integrating.md).
