# IROKA dependency license policy

## Scope and enforcement

This policy applies to every package in the locked Cargo metadata graph used by the security workflow. The workflow runs `security/check-license-policy.py` against `cargo metadata --locked --format-version 1`. The checker fails closed for missing license metadata, unknown expressions, and unapproved local/workspace packages.

The exact third-party SPDX expressions permitted are enumerated in `security/license-policy.json`. The legacy Cargo expression `MIT/Apache-2.0` is normalized to the SPDX expression `MIT OR Apache-2.0` and recorded in the report; no other expression rewriting is permitted. An AND expression requires compliance with both licenses. An OR expression permits a compliant choice among the listed alternatives.

Only the two current workspace packages, `iroka-cognitive` and `iroka-kernel`, may use `LicenseRef-Proprietary`. Any additional local package or any third-party package using that identifier is denied until explicitly reviewed and added to the policy.

## Reviewed Zlib license disposition

The standalone SPDX expression `Zlib` is an approved third-party expression. This explicitly covers `foldhash 0.2.0`, whose Cargo metadata declares `license = "Zlib"` and identifies `https://github.com/orlp/foldhash` as its upstream repository. The SPDX License List identifies `Zlib` as the zlib License.

The Zlib license permits use, modification, and redistribution, including commercial use, subject to its conditions. Distribution must not misrepresent the origin of the software; altered source versions must be plainly marked and not misrepresented as original; and the copyright/license notice must not be removed or altered from source distributions. The upstream license also says product-documentation acknowledgment is appreciated but not required. Preserve the complete upstream license text and required notices in any source distribution and include the dependency in the release third-party notices inventory. This policy entry approves the license expression for the dependency inventory; it is not a blanket approval of unrelated distribution terms or a substitute for release-specific legal review.

## Distribution obligations

Permissive licenses are not permission to omit notices. Before distributing binaries or source bundles, produce a third-party notices file containing each shipped dependency's name, version, selected license expression, and required upstream copyright/license text. Preserve upstream license and notice files. For compound expressions such as `MIT AND BSD-3-Clause`, satisfy both notice sets. Record the selected alternative for OR expressions in the release notice inventory.

The current workspace's `LicenseRef-Proprietary` declaration identifies an internal licensing category; it does not itself supply a proprietary license grant or substitute for separately approved proprietary terms. No public redistribution or commercial licensing approval is implied by this technical allowlist.

## Change control

Any new dependency, changed license expression, local crate, Git dependency, or registry source outside the reviewed inventory must fail CI until this policy is reviewed and updated. Policy changes require an explicit diff and a fresh exact-SHA security assessment.
