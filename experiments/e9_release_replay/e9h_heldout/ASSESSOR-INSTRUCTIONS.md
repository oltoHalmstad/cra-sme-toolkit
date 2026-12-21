# E9-H labelling: instructions for assessors

You judge whether a release's **component inventory** (the list a release gate would check for vulnerabilities) is complete. Work alone. Do not discuss items with the other assessor until both sheets are submitted.

**Do not look at, and do not run:** release-gate decisions, completeness-rule output, Syft/Trivy/other SBOM generators, or the other assessor's sheet. If you see one by accident, note it in `notes`.

## For each row of `labels_<you>.csv`
1. Open `source_url` (the exact release commit) and `build_files/<product>__<tag>.txt` (dependency and build files in that tree).
2. Open the gate's inventory, `inventory/<product>__<tag>.csv`, if there is one. `inventory_status` says whether it is available, still pending CI resolution, or absent because the product has no package manifest. If a file named `DRAFT-NOT-FOR-LABELLING.txt` is in your folder, wait for the final packet. `SHA256SUMS` lets you check that the files are unchanged.
3. Work out what the release's primary deliverable ships or loads at run time. Use the build files, Dockerfiles, CI build workflows, release artefacts and documentation.
4. Fill in:
   - `label`:
     - `COMPLETE`: every ecosystem of the shipped deliverable is covered, with at most minor omissions (dev/test tools, optional plug-ins, OS base image).
     - `INCOMPLETE`: a whole ecosystem, a bundled or vendored dependency set, or a substantial share (as a guide, about a fifth or more) of the shipped third-party packages is missing.
     - `UNDETERMINED`: the records do not allow a judgement.
   - `confidence`: high / medium / low.
   - `missing_or_extra_components`: what is missing (or wrongly included), briefly.
   - `evidence_consulted`: the files, workflows or artefacts you used.
   - `notes`: anything else.
5. Leave the other columns unchanged, including `commit_sha` and `assessor`. Return the CSV.

Expected time: 5–15 minutes per release. Items for the same product may look alike; judge each one at its own commit.
