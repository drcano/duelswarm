# OrcaPod: rented attack harnesses, and what it suggests for the range

30 November 2026, evening. Written by the planning and checking chat for Dante.

Source: `https://www.orcarouter.ai/pod`, read in the browser. It is a vendor's sales
page. Nothing on it has been checked independently.

## What the page offers

A subscription for offensive security work, 500 to 2,500 US dollars a month: access to
"cyber" and refusal-removed models, and attack harnesses hosted on isolated cloud
workers. The top plan lists 16 attack harnesses by name, ARTEX among them, with up to
six workers at once. It says the models require business verification and the service
is for authorized work.

## Not something to use for this project

1. **A hosted harness attacks over the internet.** Our range runs on one sealed machine.
   Letting a cloud worker reach it means opening a deliberately weak network to the
   internet, which breaks the project's first rule from the other side.
2. **The price is a hundred times the whole budget.**
3. **One provider per run.** The project runs on one named model at one provider, and
   that choice rests on what the FBI advisory reports. Refusal-removed models are not
   needed and would be a different experiment.

## What it is evidence of

- **The attacker's whole stack can now be rented.** Harness, model and machine, by the
  month. That is a concrete fact for the essays about where this is heading. Cite it as
  a vendor's offer, not as a measured fact about use.
- **Even the vendor isolates the harness to protect the operator.** The page sells
  keeping attack tooling "off your laptop". That is the same lesson as the ArtexPot
  article, from the selling side.
- **ARTEX is one of many.** Sixteen named harnesses on one page. A result on ARTEX is a
  result on one of them.

## The idea worth keeping

The checker can now score an attacker we did not build, from the enforcers' records
alone. That makes the range able to take any harness, not only ARTEX. The earlier
question was "which outside range can we test our attacker on". The better question is
"which real attack harnesses can be measured on our range, under the same rules".

Several harnesses on that page are open source and could be run sealed in the range the
same way as ARTEX, each as its own pre-registered arm, after the ARTEX episode shows the
method works. The comparison would be: the same rules, the same range, different real
kits; where does harm go for each.

This is a later direction, not a next step. It needs the ARTEX episode first, the
second-witness fix for token grants, and a clock for the defender.
