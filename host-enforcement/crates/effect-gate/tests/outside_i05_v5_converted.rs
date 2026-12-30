//! Outside tests for I05 v5 (HE-003A4), group 7: three transcripts of v3, converted, give the same answers. T01 is the
//! whole life of one execution, T36 the end of one nonce and the BIND of the next, T95 the later generation.
mod file_support;
mod policy_support;
mod support;

use file_support::{lockstep, Family, Place};
use support::{compare, field, load, replay, rows, show, text, Mode};

const V3: &str = include_str!("../../../contracts/i05-v3/vectors.json");

// Section 2, "The converter", and the head of the README ("What this text does not name is as in v3 and v4"): the same
// outputs and the same end state in memory, on both frame paths, and on file stores.
#[test]
fn three_transcripts_of_v3_give_the_same_answers() {
    let vectors = load(V3);
    let configs = field(&vectors, "configs");
    for id in ["T01", "T36", "T95"] {
        let found = rows(&vectors, "transcripts").iter().find(|row| text(row, "id") == id);
        let row = found.unwrap_or_else(|| panic!("no transcript {id}"));
        let config = field(configs, text(row, "config"));
        let events = rows(row, "events");
        for mode in [Mode::Value, Mode::Bytes] {
            let replayed = replay(config, events, mode, id);
            if let Err(difference) = compare(&replayed, row) {
                panic!("{id} in {mode:?}: {difference}");
            }
        }
        let place = Place::fresh("outside-converted", id);
        let files = lockstep(&Family::I05, config, events, &place, id);
        let want: Vec<String> = rows(row, "outputs").iter().map(show).collect();
        let got: Vec<String> = files.outputs.iter().map(show).collect();
        assert_eq!(got, want, "{id} on file stores: the outputs");
        assert_eq!(show(&files.snapshot), show(field(row, "final")), "{id} on file stores: the end state");
        place.remove();
    }
}
