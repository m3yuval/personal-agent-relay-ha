# Home Assistant build validation

The native amd64 and arm64 jobs check the exact source manifest and dependency hashes, then build and run the readiness-only add-on with networking disabled. They do not publish an image or install it on a Home Assistant Supervisor. Keep the default branch separate until the candidate passes.
