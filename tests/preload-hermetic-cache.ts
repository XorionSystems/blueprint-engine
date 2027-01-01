/** Keeps `bun test` hermetic: no test may read or populate the developer's real C++ TU cache unless it opts in. */
process.env.BP_TU_CACHE_DIR = "off";
