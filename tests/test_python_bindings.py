#!/usr/bin/env python3
"""Smoke test for catbird-mls Python bindings."""
import sys
import os

# Add generated bindings directory to path (supports both packaged and direct layouts)
_root = os.path.join(os.path.dirname(__file__), '..')
sys.path.insert(0, os.path.join(_root, 'build', 'python', 'catbird_mls'))
sys.path.insert(0, os.path.join(_root, 'build', 'python'))


def test_import():
    """Verify the bindings can be imported."""
    try:
        import catbird_mls
        print("catbird_mls module imported successfully")
        return True
    except ImportError as e:
        print(f"Failed to import catbird_mls: {e}")
        return False


def test_types_available():
    """Verify key UniFFI-exported types are available."""
    import catbird_mls

    expected_types = [
        'CatbirdMlsClient',
        'CatbirdMlsClientConfig',
        'CatbirdMlsError',
    ]

    missing = [t for t in expected_types if not hasattr(catbird_mls, t)]

    if missing:
        print(f"Missing types: {missing}")
        return False

    print(f"All {len(expected_types)} expected types found")
    return True

if __name__ == '__main__':
    results = [test_import()]
    if results[0]:
        results.append(test_types_available())

    if all(results):
        print("\n✅ All smoke tests passed!")
        sys.exit(0)
    else:
        print("\n❌ Some smoke tests failed")
        sys.exit(1)
