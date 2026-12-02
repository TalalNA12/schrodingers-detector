# Initial PE feature schema (proposed pe-v1)

Shared contract for the live extractor and offline training. All values are finite numbers. Use identical extraction logic and column order in training and inference. Do not include labels, filenames, hashes, source identifiers or family names as model inputs.

| Ordered feature | Definition |
|---|---|
| file_size | Raw byte length |
| is_pe64 | 1 for PE32+, otherwise 0 |
| entry_point_rva | Optional header entry point RVA |
| image_size | Optional header SizeOfImage |
| headers_size | Optional header SizeOfHeaders |
| section_count | Number of validated sections |
| readable_section_count | Sections with read flag |
| writable_section_count | Sections with write flag |
| executable_section_count | Sections with execute flag |
| wx_section_count | Sections with both write and execute flags |
| mean_section_entropy | Arithmetic mean over nonempty section raw bytes |
| max_section_entropy | Maximum over nonempty sections |
| min_section_entropy | Minimum over nonempty sections |
| high_entropy_section_count | Nonempty sections with entropy > 7.0 |
| total_section_raw_size | Sum of validated raw section sizes |
| total_section_virtual_size | Sum of section virtual sizes |
| imported_dll_count | Unique case-insensitive DLL names in normal import directory |
| imported_function_count | Count of normal import entries, including ordinals |
| ordinal_import_count | Number of ordinal-only normal imports |
| crypto_import_count | Named imports categorized as cryptography |
| filesystem_import_count | Named imports categorized as filesystem |
| process_import_count | Named imports categorized as process/memory |
| registry_import_count | Named imports categorized as registry |
| other_import_count | All remaining import entries including ordinals |

Entropy is Shannon entropy in bits per byte (0–8), over validated raw section bytes; empty sections have null evidence entropy and are excluded from statistics. If no nonempty sections exist, all aggregate entropy values are 0. Missing normal import directory means zero counts only when validly absent; malformed or failed parsing must not silently become zeros. Delay imports are excluded for v1. The parser owner must document a deterministic versioned API-category mapping (case-insensitive exact names, mutually exclusive) before training. Header/section fields must be bounds checked. Reject malformed structures rather than silently accepting incomplete vectors.

Image conversion contract: row-major raw bytes, deterministic width rule (proposed 256 columns for FYP-I), zero-pad last row, resize grayscale to 128x128 with bilinear interpolation, encode PNG. This is visualization only; no CNN or image-derived ML input at this milestone. Review the fixed-width decision against final SRS before FYP-II.

When a model is trained, save the exact ordered schema, category-map version, extractor version, model artifact hash, split manifest identifier, threshold, metrics and package versions. Fit any transformations on training data only; control related-sample leakage and keep test data untouched until evaluation. No inference until artifact and schema validation succeed.
