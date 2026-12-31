# Taster demo

A small to-do API that uses Express 4. It shows how [Taster](https://github.com/kanak227/Taster) tests a package update in a throwaway VM.

**Planted on purpose:** the code uses `app.del()` and `app.get('*')`, which Express 5 no longer accepts, so updating Express breaks it.

The `taster` folder is a copy from the Taster repo.
