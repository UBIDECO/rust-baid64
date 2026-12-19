// Base64 encoding extended with HRP and mnemonic checksum information
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2024-2027 by
//     Dr. Maxim Orlovsky <orlovsky@ubideco.org>
//
// Copyright (C) 2024-2027 UBIDECO Institute, Switzerland. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Derived from the `mnemonicode` specification and 1,633-word dictionary by
// Oren Tirosh (Copyright (c) 2000 Oren Tirosh <oren@hishome.net>) and the
// `mnemonic` Rust port by Matt Brubeck (Copyright (c) 2017 Matt Brubeck
// <mbrubeck@limpet.net>), originally distributed under the MIT License:
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

//! Compact, const-friendly, and auditable phonetic mnemonic encoding and
//! decoding (`mnemonicode`).
//!
//! Encodes binary data into hyphen-separated English words from a compile-time
//! verified 1,633-word dictionary ([`WORDS`]): each 32-bit little-endian group
//! maps to three base words (`w0-w1-w2`), separated from subsequent groups by
//! `"--"`, while trailing 8-, 16-, and 24-bit remainders map unambiguously to
//! one, two, or three words (using one of the seven 3-letter remainder words in
//! the third position).
//!
//! Provides zero-allocation `const` slice primitives ([`encode_slice`],
//! [`decode_slice`], [`decoded_len`]), a stack-allocated 4-byte [`WordTriple`],
//! and a streaming zero-allocation [`MnemonicDisplay`] adapter ([`display`]).
#![cfg_attr(
    feature = "amplify_io",
    doc = "With the `amplify_io` feature enabled, zero-allocation streaming I/O helpers \
           ([`encode_to`], [`encode_reader`], [`decode_to`], [`decode_reader`]) are available."
)]
#![cfg_attr(
    not(feature = "amplify_io"),
    doc = "Enabling the `amplify_io` feature adds zero-allocation streaming I/O helpers \
           (`encode_to`, `encode_reader`, `decode_to`, `decode_reader`)."
)]
#![cfg_attr(
    feature = "alloc",
    doc = "With the `alloc` feature enabled, allocating helpers ([`encode`], [`to_string`], \
           [`decode`]) are also available."
)]
#![cfg_attr(
    not(feature = "alloc"),
    doc = "Enabling the `alloc` feature adds allocating helpers (`encode`, `to_string`, `decode`)."
)]
//!
//! All decoders strictly enforce canonical encoding: only lowercase ASCII words
//! separated by canonical `"-"` (intra-group) and `"--"` (inter-group) hyphens
//! are accepted, and non-canonical integer overflows in 8-, 16-, 24-, and
//! 32-bit groups are rejected.
//!
//! # Example
//!
//! ```
//! use baid64::mnemonic;
//!
//! let bytes = [101, 2, 240, 6, 108, 11, 20, 97];
//! let mut enc_buf = [0u8; 64];
//! let encoded = mnemonic::encode_slice(&bytes, &mut enc_buf).unwrap();
//! assert_eq!(encoded, "digital-apollo-aroma--rival-artist-rebel");
//!
//! let mut dec_buf = [0u8; 8];
//! let decoded = mnemonic::decode_slice(encoded.as_bytes(), &mut dec_buf).unwrap();
//! assert_eq!(decoded, bytes);
//! ```

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::{self, Debug, Display, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::Deref;

use amplify_derive::{Display, Error, From};
#[cfg(feature = "amplify_io")]
use amplify_io::traits::{Read, Write};
#[cfg(feature = "amplify_io")]
use amplify_io::{ErrorKind, IoError, IoResult};

#[cfg(feature = "amplify_io")]
use crate::io::read_chunk;

/// Radix used to encode 32-bit groups into three base words (`1626^3 > 2^32`).
pub const BASE: u32 = 1626;

/// Number of dedicated 3-letter words used to disambiguate 24-bit remainders.
pub const REMAINDER_WORDS: usize = 7;

/// Total number of words in [`WORDS`] (`1633`).
pub const WORDLIST_LEN: usize = BASE as usize + REMAINDER_WORDS;

/// Minimum byte length of a word in [`WORDS`] (`3`, used by 24-bit remainder
/// words).
pub const MIN_WORD_LEN: usize = 3;

/// Maximum byte length of a word in [`WORDS`] (`7`).
pub const MAX_WORD_LEN: usize = 7;

/// Maximum byte length of a three-word mnemonic encoding a 4-byte (`u32`)
/// value (`7 + 1 + 7 + 1 + 7 = 23`).
pub const TRIPLE_MAX_LEN: usize = MAX_WORD_LEN * 3 + 2;

const BASE_SQ: u32 = BASE * BASE;

/// Ordered 1,633-word `mnemonicode` dictionary (`1,626` base words of 4–7
/// letters followed by `7` three-letter 24-bit remainder words).
#[rustfmt::skip]
pub static WORDS: [&str; WORDLIST_LEN] = [
    "academy",  "acrobat",  "active",   "actor",    "adam",     "admiral",
    "adrian",   "africa",   "agenda",   "agent",    "airline",  "airport",
    "aladdin",  "alarm",    "alaska",   "albert",   "albino",   "album",
    "alcohol",  "alex",     "algebra",  "alibi",    "alice",    "alien",
    "alpha",    "alpine",   "amadeus",  "amanda",   "amazon",   "amber",
    "america",  "amigo",    "analog",   "anatomy",  "angel",    "animal",
    "antenna",  "antonio",  "apollo",   "april",    "archive",  "arctic",
    "arizona",  "arnold",   "aroma",    "arthur",   "artist",   "asia",
    "aspect",   "aspirin",  "athena",   "athlete",  "atlas",    "audio",
    "august",   "austria",  "axiom",    "aztec",    "balance",  "ballad",
    "banana",   "bandit",   "banjo",    "barcode",  "baron",    "basic",
    "battery",  "belgium",  "berlin",   "bermuda",  "bernard",  "bikini",
    "binary",   "bingo",    "biology",  "block",    "blonde",   "bonus",
    "boris",    "boston",   "boxer",    "brandy",   "bravo",    "brazil",
    "bronze",   "brown",    "bruce",    "bruno",    "burger",   "burma",
    "cabinet",  "cactus",   "cafe",     "cairo",    "cake",     "calypso",
    "camel",    "camera",   "campus",   "canada",   "canal",    "cannon",
    "canoe",    "cantina",  "canvas",   "canyon",   "capital",  "caramel",
    "caravan",  "carbon",   "cargo",    "carlo",    "carol",    "carpet",
    "cartel",   "casino",   "castle",   "castro",   "catalog",  "caviar",
    "cecilia",  "cement",   "center",   "century",  "ceramic",  "chamber",
    "chance",   "change",   "chaos",    "charlie",  "charm",    "charter",
    "chef",     "chemist",  "cherry",   "chess",    "chicago",  "chicken",
    "chief",    "china",    "cigar",    "cinema",   "circus",   "citizen",
    "city",     "clara",    "classic",  "claudia",  "clean",    "client",
    "climax",   "clinic",   "clock",    "club",     "cobra",    "coconut",
    "cola",     "collect",  "colombo",  "colony",   "color",    "combat",
    "comedy",   "comet",    "command",  "compact",  "company",  "complex",
    "concept",  "concert",  "connect",  "consul",   "contact",  "context",
    "contour",  "control",  "convert",  "copy",     "corner",   "corona",
    "correct",  "cosmos",   "couple",   "courage",  "cowboy",   "craft",
    "crash",    "credit",   "cricket",  "critic",   "crown",    "crystal",
    "cuba",     "culture",  "dallas",   "dance",    "daniel",   "david",
    "decade",   "decimal",  "deliver",  "delta",    "deluxe",   "demand",
    "demo",     "denmark",  "derby",    "design",   "detect",   "develop",
    "diagram",  "dialog",   "diamond",  "diana",    "diego",    "diesel",
    "diet",     "digital",  "dilemma",  "diploma",  "direct",   "disco",
    "disney",   "distant",  "doctor",   "dollar",   "dominic",  "domino",
    "donald",   "dragon",   "drama",    "dublin",   "duet",     "dynamic",
    "east",     "ecology",  "economy",  "edgar",    "egypt",    "elastic",
    "elegant",  "element",  "elite",    "elvis",    "email",    "energy",
    "engine",   "english",  "episode",  "equator",  "escort",   "ethnic",
    "europe",   "everest",  "evident",  "exact",    "example",  "exit",
    "exotic",   "export",   "express",  "extra",    "fabric",   "factor",
    "falcon",   "family",   "fantasy",  "fashion",  "fiber",    "fiction",
    "fidel",    "fiesta",   "figure",   "film",     "filter",   "final",
    "finance",  "finish",   "finland",  "flash",    "florida",  "flower",
    "fluid",    "flute",    "focus",    "ford",     "forest",   "formal",
    "format",   "formula",  "fortune",  "forum",    "fragile",  "france",
    "frank",    "friend",   "frozen",   "future",   "gabriel",  "galaxy",
    "gallery",  "gamma",    "garage",   "garden",   "garlic",   "gemini",
    "general",  "genetic",  "genius",   "germany",  "global",   "gloria",
    "golf",     "gondola",  "gong",     "good",     "gordon",   "gorilla",
    "grand",    "granite",  "graph",    "green",    "group",    "guide",
    "guitar",   "guru",     "hand",     "happy",    "harbor",   "harmony",
    "harvard",  "havana",   "hawaii",   "helena",   "hello",    "henry",
    "hilton",   "history",  "horizon",  "hotel",    "human",    "humor",
    "icon",     "idea",     "igloo",    "igor",     "image",    "impact",
    "import",   "index",    "india",    "indigo",   "input",    "insect",
    "instant",  "iris",     "italian",  "jacket",   "jacob",    "jaguar",
    "janet",    "japan",    "jargon",   "jazz",     "jeep",     "john",
    "joker",    "jordan",   "jumbo",    "june",     "jungle",   "junior",
    "jupiter",  "karate",   "karma",    "kayak",    "kermit",   "kilo",
    "king",     "koala",    "korea",    "labor",    "lady",     "lagoon",
    "laptop",   "laser",    "latin",    "lava",     "lecture",  "left",
    "legal",    "lemon",    "level",    "lexicon",  "liberal",  "libra",
    "limbo",    "limit",    "linda",    "linear",   "lion",     "liquid",
    "liter",    "little",   "llama",    "lobby",    "lobster",  "local",
    "logic",    "logo",     "lola",     "london",   "lotus",    "lucas",
    "lunar",    "machine",  "macro",    "madam",    "madonna",  "madrid",
    "maestro",  "magic",    "magnet",   "magnum",   "major",    "mama",
    "mambo",    "manager",  "mango",    "manila",   "marco",    "marina",
    "market",   "mars",     "martin",   "marvin",   "master",   "matrix",
    "maximum",  "media",    "medical",  "mega",     "melody",   "melon",
    "memo",     "mental",   "mentor",   "menu",     "mercury",  "message",
    "metal",    "meteor",   "meter",    "method",   "metro",    "mexico",
    "miami",    "micro",    "million",  "mineral",  "minimum",  "minus",
    "minute",   "miracle",  "mirage",   "miranda",  "mister",   "mixer",
    "mobile",   "model",    "modem",    "modern",   "modular",  "moment",
    "monaco",   "monica",   "monitor",  "mono",     "monster",  "montana",
    "morgan",   "motel",    "motif",    "motor",    "mozart",   "multi",
    "museum",   "music",    "mustang",  "natural",  "neon",     "nepal",
    "neptune",  "nerve",    "neutral",  "nevada",   "news",     "ninja",
    "nirvana",  "normal",   "nova",     "novel",    "nuclear",  "numeric",
    "nylon",    "oasis",    "object",   "observe",  "ocean",    "octopus",
    "olivia",   "olympic",  "omega",    "opera",    "optic",    "optimal",
    "orange",   "orbit",    "organic",  "orient",   "origin",   "orlando",
    "oscar",    "oxford",   "oxygen",   "ozone",    "pablo",    "pacific",
    "pagoda",   "palace",   "pamela",   "panama",   "panda",    "panel",
    "panic",    "paradox",  "pardon",   "paris",    "parker",   "parking",
    "parody",   "partner",  "passage",  "passive",  "pasta",    "pastel",
    "patent",   "patriot",  "patrol",   "patron",   "pegasus",  "pelican",
    "penguin",  "pepper",   "percent",  "perfect",  "perfume",  "period",
    "permit",   "person",   "peru",     "phone",    "photo",    "piano",
    "picasso",  "picnic",   "picture",  "pigment",  "pilgrim",  "pilot",
    "pirate",   "pixel",    "pizza",    "planet",   "plasma",   "plaster",
    "plastic",  "plaza",    "pocket",   "poem",     "poetic",   "poker",
    "polaris",  "police",   "politic",  "polo",     "polygon",  "pony",
    "popcorn",  "popular",  "postage",  "postal",   "precise",  "prefix",
    "premium",  "present",  "price",    "prince",   "printer",  "prism",
    "private",  "product",  "profile",  "program",  "project",  "protect",
    "proton",   "public",   "pulse",    "puma",     "pyramid",  "queen",
    "radar",    "radio",    "random",   "rapid",    "rebel",    "record",
    "recycle",  "reflex",   "reform",   "regard",   "regular",  "relax",
    "report",   "reptile",  "reverse",  "ricardo",  "ringo",    "ritual",
    "robert",   "robot",    "rocket",   "rodeo",    "romeo",    "royal",
    "russian",  "safari",   "salad",    "salami",   "salmon",   "salon",
    "salute",   "samba",    "sandra",   "santana",  "sardine",  "school",
    "screen",   "script",   "second",   "secret",   "section",  "segment",
    "select",   "seminar",  "senator",  "senior",   "sensor",   "serial",
    "service",  "sheriff",  "shock",    "sierra",   "signal",   "silicon",
    "silver",   "similar",  "simon",    "single",   "siren",    "slogan",
    "social",   "soda",     "solar",    "solid",    "solo",     "sonic",
    "soviet",   "special",  "speed",    "spiral",   "spirit",   "sport",
    "static",   "station",  "status",   "stereo",   "stone",    "stop",
    "street",   "strong",   "student",  "studio",   "style",    "subject",
    "sultan",   "super",    "susan",    "sushi",    "suzuki",   "switch",
    "symbol",   "system",   "tactic",   "tahiti",   "talent",   "tango",
    "tarzan",   "taxi",     "telex",    "tempo",    "tennis",   "texas",
    "textile",  "theory",   "thermos",  "tiger",    "titanic",  "tokyo",
    "tomato",   "topic",    "tornado",  "toronto",  "torpedo",  "total",
    "totem",    "tourist",  "tractor",  "traffic",  "transit",  "trapeze",
    "travel",   "tribal",   "trick",    "trident",  "trilogy",  "tripod",
    "tropic",   "trumpet",  "tulip",    "tuna",     "turbo",    "twist",
    "ultra",    "uniform",  "union",    "uranium",  "vacuum",   "valid",
    "vampire",  "vanilla",  "vatican",  "velvet",   "ventura",  "venus",
    "vertigo",  "veteran",  "victor",   "video",    "vienna",   "viking",
    "village",  "vincent",  "violet",   "violin",   "virtual",  "virus",
    "visa",     "vision",   "visitor",  "visual",   "vitamin",  "viva",
    "vocal",    "vodka",    "volcano",  "voltage",  "volume",   "voyage",
    "water",    "weekend",  "welcome",  "western",  "window",   "winter",
    "wizard",   "wolf",     "world",    "xray",     "yankee",   "yoga",
    "yogurt",   "yoyo",     "zebra",    "zero",     "zigzag",   "zipper",
    "zodiac",   "zoom",     "abraham",  "action",   "address",  "alabama",
    "alfred",   "almond",   "ammonia",  "analyze",  "annual",   "answer",
    "apple",    "arena",    "armada",   "arsenal",  "atlanta",  "atomic",
    "avenue",   "average",  "bagel",    "baker",    "ballet",   "bambino",
    "bamboo",   "barbara",  "basket",   "bazaar",   "benefit",  "bicycle",
    "bishop",   "blitz",    "bonjour",  "bottle",   "bridge",   "british",
    "brother",  "brush",    "budget",   "cabaret",  "cadet",    "candle",
    "capitan",  "capsule",  "career",   "cartoon",  "channel",  "chapter",
    "cheese",   "circle",   "cobalt",   "cockpit",  "college",  "compass",
    "comrade",  "condor",   "crimson",  "cyclone",  "darwin",   "declare",
    "degree",   "delete",   "delphi",   "denver",   "desert",   "divide",
    "dolby",    "domain",   "domingo",  "double",   "drink",    "driver",
    "eagle",    "earth",    "echo",     "eclipse",  "editor",   "educate",
    "edward",   "effect",   "electra",  "emerald",  "emotion",  "empire",
    "empty",    "escape",   "eternal",  "evening",  "exhibit",  "expand",
    "explore",  "extreme",  "ferrari",  "first",    "flag",     "folio",
    "forget",   "forward",  "freedom",  "fresh",    "friday",   "fuji",
    "galileo",  "garcia",   "genesis",  "gold",     "gravity",  "habitat",
    "hamlet",   "harlem",   "helium",   "holiday",  "house",    "hunter",
    "ibiza",    "iceberg",  "imagine",  "infant",   "isotope",  "jackson",
    "jamaica",  "jasmine",  "java",     "jessica",  "judo",     "kitchen",
    "lazarus",  "letter",   "license",  "lithium",  "loyal",    "lucky",
    "magenta",  "mailbox",  "manual",   "marble",   "mary",     "maxwell",
    "mayor",    "milk",     "monarch",  "monday",   "money",    "morning",
    "mother",   "mystery",  "native",   "nectar",   "nelson",   "network",
    "next",     "nikita",   "nobel",    "nobody",   "nominal",  "norway",
    "nothing",  "number",   "october",  "office",   "oliver",   "opinion",
    "option",   "order",    "outside",  "package",  "pancake",  "pandora",
    "panther",  "papa",     "patient",  "pattern",  "pedro",    "pencil",
    "people",   "phantom",  "philips",  "pioneer",  "pluto",    "podium",
    "portal",   "potato",   "prize",    "process",  "protein",  "proxy",
    "pump",     "pupil",    "python",   "quality",  "quarter",  "quiet",
    "rabbit",   "radical",  "radius",   "rainbow",  "ralph",    "ramirez",
    "ravioli",  "raymond",  "respect",  "respond",  "result",   "resume",
    "retro",    "richard",  "right",    "risk",     "river",    "roger",
    "roman",    "rondo",    "sabrina",  "salary",   "salsa",    "sample",
    "samuel",   "saturn",   "savage",   "scarlet",  "scoop",    "scorpio",
    "scratch",  "scroll",   "sector",   "serpent",  "shadow",   "shampoo",
    "sharon",   "sharp",    "short",    "shrink",   "silence",  "silk",
    "simple",   "slang",    "smart",    "smoke",    "snake",    "society",
    "sonar",    "sonata",   "soprano",  "source",   "sparta",   "sphere",
    "spider",   "sponsor",  "spring",   "acid",     "adios",    "agatha",
    "alamo",    "alert",    "almanac",  "aloha",    "andrea",   "anita",
    "arcade",   "aurora",   "avalon",   "baby",     "baggage",  "balloon",
    "bank",     "basil",    "begin",    "biscuit",  "blue",     "bombay",
    "brain",    "brenda",   "brigade",  "cable",    "carmen",   "cello",
    "celtic",   "chariot",  "chrome",   "citrus",   "civil",    "cloud",
    "common",   "compare",  "cool",     "copper",   "coral",    "crater",
    "cubic",    "cupid",    "cycle",    "depend",   "door",     "dream",
    "dynasty",  "edison",   "edition",  "enigma",   "equal",    "eric",
    "event",    "evita",    "exodus",   "extend",   "famous",   "farmer",
    "food",     "fossil",   "frog",     "fruit",    "geneva",   "gentle",
    "george",   "giant",    "gilbert",  "gossip",   "gram",     "greek",
    "grille",   "hammer",   "harvest",  "hazard",   "heaven",   "herbert",
    "heroic",   "hexagon",  "husband",  "immune",   "inca",     "inch",
    "initial",  "isabel",   "ivory",    "jason",    "jerome",   "joel",
    "joshua",   "journal",  "judge",    "juliet",   "jump",     "justice",
    "kimono",   "kinetic",  "leonid",   "lima",     "maze",     "medusa",
    "member",   "memphis",  "michael",  "miguel",   "milan",    "mile",
    "miller",   "mimic",    "mimosa",   "mission",  "monkey",   "moral",
    "moses",    "mouse",    "nancy",    "natasha",  "nebula",   "nickel",
    "nina",     "noise",    "orchid",   "oregano",  "origami",  "orinoco",
    "orion",    "othello",  "paper",    "paprika",  "prelude",  "prepare",
    "pretend",  "profit",   "promise",  "provide",  "puzzle",   "remote",
    "repair",   "reply",    "rival",    "riviera",  "robin",    "rose",
    "rover",    "rudolf",   "saga",     "sahara",   "scholar",  "shelter",
    "ship",     "shoe",     "sigma",    "sister",   "sleep",    "smile",
    "spain",    "spark",    "split",    "spray",    "square",   "stadium",
    "star",     "storm",    "story",    "strange",  "stretch",  "stuart",
    "subway",   "sugar",    "sulfur",   "summer",   "survive",  "sweet",
    "swim",     "table",    "taboo",    "target",   "teacher",  "telecom",
    "temple",   "tibet",    "ticket",   "tina",     "today",    "toga",
    "tommy",    "tower",    "trivial",  "tunnel",   "turtle",   "twin",
    "uncle",    "unicorn",  "unique",   "update",   "valery",   "vega",
    "version",  "voodoo",   "warning",  "william",  "wonder",   "year",
    "yellow",   "young",    "absent",   "absorb",   "accent",   "alfonso",
    "alias",    "ambient",  "andy",     "anvil",    "appear",   "apropos",
    "archer",   "ariel",    "armor",    "arrow",    "austin",   "avatar",
    "axis",     "baboon",   "bahama",   "bali",     "balsa",    "bazooka",
    "beach",    "beast",    "beatles",  "beauty",   "before",   "benny",
    "betty",    "between",  "beyond",   "billy",    "bison",    "blast",
    "bless",    "bogart",   "bonanza",  "book",     "border",   "brave",
    "bread",    "break",    "broken",   "bucket",   "buenos",   "buffalo",
    "bundle",   "button",   "buzzer",   "byte",     "caesar",   "camilla",
    "canary",   "candid",   "carrot",   "cave",     "chant",    "child",
    "choice",   "chris",    "cipher",   "clarion",  "clark",    "clever",
    "cliff",    "clone",    "conan",    "conduct",  "congo",    "content",
    "costume",  "cotton",   "cover",    "crack",    "current",  "danube",
    "data",     "decide",   "desire",   "detail",   "dexter",   "dinner",
    "dispute",  "donor",    "druid",    "drum",     "easy",     "eddie",
    "enjoy",    "enrico",   "epoxy",    "erosion",  "except",   "exile",
    "explain",  "fame",     "fast",     "father",   "felix",    "field",
    "fiona",    "fire",     "fish",     "flame",    "flex",     "flipper",
    "float",    "flood",    "floor",    "forbid",   "forever",  "fractal",
    "frame",    "freddie",  "front",    "fuel",     "gallop",   "game",
    "garbo",    "gate",     "gibson",   "ginger",   "giraffe",  "gizmo",
    "glass",    "goblin",   "gopher",   "grace",    "gray",     "gregory",
    "grid",     "griffin",  "ground",   "guest",    "gustav",   "gyro",
    "hair",     "halt",     "harris",   "heart",    "heavy",    "herman",
    "hippie",   "hobby",    "honey",    "hope",     "horse",    "hostel",
    "hydro",    "imitate",  "info",     "ingrid",   "inside",   "invent",
    "invest",   "invite",   "iron",     "ivan",     "james",    "jester",
    "jimmy",    "join",     "joseph",   "juice",    "julius",   "july",
    "justin",   "kansas",   "karl",     "kevin",    "kiwi",     "ladder",
    "lake",     "laura",    "learn",    "legacy",   "legend",   "lesson",
    "life",     "light",    "list",     "locate",   "lopez",    "lorenzo",
    "love",     "lunch",    "malta",    "mammal",   "margo",    "marion",
    "mask",     "match",    "mayday",   "meaning",  "mercy",    "middle",
    "mike",     "mirror",   "modest",   "morph",    "morris",   "nadia",
    "nato",     "navy",     "needle",   "neuron",   "never",    "newton",
    "nice",     "night",    "nissan",   "nitro",    "nixon",    "north",
    "oberon",   "octavia",  "ohio",     "olga",     "open",     "opus",
    "orca",     "oval",     "owner",    "page",     "paint",    "palma",
    "parade",   "parent",   "parole",   "paul",     "peace",    "pearl",
    "perform",  "phoenix",  "phrase",   "pierre",   "pinball",  "place",
    "plate",    "plato",    "plume",    "pogo",     "point",    "polite",
    "polka",    "poncho",   "powder",   "prague",   "press",    "presto",
    "pretty",   "prime",    "promo",    "quasi",    "quest",    "quick",
    "quiz",     "quota",    "race",     "rachel",   "raja",     "ranger",
    "region",   "remark",   "rent",     "reward",   "rhino",    "ribbon",
    "rider",    "road",     "rodent",   "round",    "rubber",   "ruby",
    "rufus",    "sabine",   "saddle",   "sailor",   "saint",    "salt",
    "satire",   "scale",    "scuba",    "season",   "secure",   "shake",
    "shallow",  "shannon",  "shave",    "shelf",    "sherman",  "shine",
    "shirt",    "side",     "sinatra",  "sincere",  "size",     "slalom",
    "slow",     "small",    "snow",     "sofia",    "song",     "sound",
    "south",    "speech",   "spell",    "spend",    "spoon",    "stage",
    "stamp",    "stand",    "state",    "stella",   "stick",    "sting",
    "stock",    "store",    "sunday",   "sunset",   "support",  "sweden",
    "swing",    "tape",     "think",    "thomas",   "tictac",   "time",
    "toast",    "tobacco",  "tonight",  "torch",    "torso",    "touch",
    "toyota",   "trade",    "tribune",  "trinity",  "triton",   "truck",
    "trust",    "type",     "under",    "unit",     "urban",    "urgent",
    "user",     "value",    "vendor",   "venice",   "verona",   "vibrate",
    "virgo",    "visible",  "vista",    "vital",    "voice",    "vortex",
    "waiter",   "watch",    "wave",     "weather",  "wedding",  "wheel",
    "whiskey",  "wisdom",   "deal",     "null",     "nurse",    "quebec",
    "reserve",  "reunion",  "roof",     "singer",   "verbal",   "amen",
    "ego",      "fax",      "jet",      "job",      "rio",      "ski",
    "yes",
];

#[inline]
const fn cmp_bytes(a: &[u8], b: &[u8]) -> Ordering {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return Ordering::Less;
        }
        if a[i] > b[i] {
            return Ordering::Greater;
        }
        i += 1;
    }
    if a.len() < b.len() {
        Ordering::Less
    } else if a.len() > b.len() {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

// Compile-time validated, lexicographically sorted lookup table into `WORDS`.
static SORTED_WORD_INDICES: [u16; WORDLIST_LEN] = {
    let mut indices = [0u16; WORDLIST_LEN];
    let mut i = 0;
    while i < WORDLIST_LEN {
        let word = WORDS[i].as_bytes();
        if i < BASE as usize {
            assert!(
                word.len() >= 4 && word.len() <= MAX_WORD_LEN,
                "base mnemonic words must be 4..=7 bytes"
            );
        } else {
            assert!(word.len() == MIN_WORD_LEN, "24-bit remainder mnemonic words must be 3 bytes");
        }
        let mut j = 0;
        while j < word.len() {
            assert!(
                word[j].is_ascii_lowercase(),
                "mnemonic words must contain only lowercase ASCII letters"
            );
            j += 1;
        }
        indices[i] = i as u16;
        i += 1;
    }

    let gaps = [701usize, 301, 132, 57, 23, 10, 4, 1];
    let mut g = 0;
    while g < gaps.len() {
        let gap = gaps[g];
        let mut idx = gap;
        while idx < WORDLIST_LEN {
            let temp = indices[idx];
            let temp_bytes = WORDS[temp as usize].as_bytes();
            let mut pos = idx;
            while pos >= gap &&
                matches!(
                    cmp_bytes(WORDS[indices[pos - gap] as usize].as_bytes(), temp_bytes),
                    Ordering::Greater
                )
            {
                indices[pos] = indices[pos - gap];
                pos -= gap;
            }
            indices[pos] = temp;
            idx += 1;
        }
        g += 1;
    }

    let mut k = 0;
    while k + 1 < WORDLIST_LEN {
        let a = WORDS[indices[k] as usize].as_bytes();
        let b = WORDS[indices[k + 1] as usize].as_bytes();
        assert!(
            matches!(cmp_bytes(a, b), Ordering::Less),
            "duplicate or unsorted word in mnemonic dictionary"
        );
        k += 1;
    }

    indices
};

/// Error returned when an output slice is too small to hold mnemonic-encoded
/// text.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display("output slice is too small for mnemonic encoding")]
pub struct EncodeSliceError;

/// Errors occurring during mnemonic decoding.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display(doc_comments)]
pub enum DecodeError {
    /// invalid byte {byte:#04x} in mnemonic string at offset {offset}.
    InvalidByte {
        /// Zero-based byte offset in the encoded input.
        offset: usize,
        /// Offending input byte (only `'a'..='z'` and `'-'` are valid).
        byte: u8,
    },

    /// malformed hyphen separator in mnemonic string at offset {offset}.
    InvalidSeparator {
        /// Zero-based byte offset of the unexpected or missing hyphen.
        offset: usize,
    },

    /// unrecognized mnemonic word at offset {offset}.
    UnrecognizedWord {
        /// Zero-based byte offset where the unrecognized word starts.
        offset: usize,
    },

    /// 24-bit remainder word at offset {offset} outside the third position of
    /// a word triple.
    UnexpectedRemainderWord {
        /// Zero-based byte offset of the misplaced 3-letter remainder word.
        offset: usize,
    },

    /// trailing mnemonic word at offset {offset} after a 24-bit remainder
    /// group.
    DataPastRemainder {
        /// Zero-based byte offset of the extra word following a 24-bit
        /// remainder.
        offset: usize,
    },

    /// non-canonical 32-bit word triple overflowing `u32::MAX` at offset
    /// {offset}.
    InvalidGroupValue {
        /// Zero-based byte offset of the third word in the overflowing triple.
        offset: usize,
    },

    /// non-canonical trailing remainder value overflowing {bits}-bit range at
    /// offset {offset}.
    InvalidRemainderValue {
        /// Bit width of the trailing group (`8`, `16`, or `24`).
        bits: u8,
        /// Zero-based byte offset of the final word in the trailing group.
        offset: usize,
    },
}

/// Errors occurring when decoding a mnemonic string into a caller-provided
/// slice.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum DecodeSliceError {
    /// invalid mnemonic input.
    #[from]
    #[display(inner)]
    Decode(DecodeError),

    /// output slice is too small for decoded mnemonic data.
    OutputSliceTooSmall,
}

/// Errors occurring during streaming mnemonic decoding over `amplify_io`
/// streams.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
#[derive(Clone, Eq, PartialEq, Hash, Debug, Display, Error, From)]
#[display(inner)]
pub enum DecodeIoError {
    /// Invalid mnemonic input data.
    #[from]
    Decode(DecodeError),

    /// Stream I/O error.
    #[from]
    Io(IoError),
}

#[inline]
const fn subslice(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    bytes.split_at(end).0.split_at(start).1
}

#[inline]
const fn word_index_bytes(word: &[u8]) -> Option<u16> {
    if word.len() < MIN_WORD_LEN || word.len() > MAX_WORD_LEN {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = WORDLIST_LEN;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let idx = SORTED_WORD_INDICES[mid];
        match cmp_bytes(WORDS[idx as usize].as_bytes(), word) {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Some(idx),
        }
    }
    None
}

/// Looks up `word` in [`WORDS`], returning its zero-based dictionary index
/// (`0..1633`) if present.
#[must_use]
pub const fn word_index(word: &str) -> Option<u16> { word_index_bytes(word.as_bytes()) }

/// Computes the exact number of mnemonic words required to encode `raw_len`
/// bytes.
#[must_use]
pub const fn word_count(raw_len: usize) -> usize { (raw_len / 4) * 3 + (raw_len % 4) }

#[inline]
const fn encode_chunk(chunk: &[u8]) -> (usize, [&'static str; 3]) {
    match *chunk {
        [b0] => (1, [WORDS[b0 as usize], "", ""]),
        [b0, b1] => {
            let x = u16::from_le_bytes([b0, b1]) as u32;
            let w0 = WORDS[(x % BASE) as usize];
            let w1 = WORDS[(x / BASE) as usize];
            (2, [w0, w1, ""])
        }
        [b0, b1, b2] => {
            let x = u32::from_le_bytes([b0, b1, b2, 0]);
            let w0 = WORDS[(x % BASE) as usize];
            let w1 = WORDS[((x / BASE) % BASE) as usize];
            let w2 = WORDS[(BASE + x / BASE_SQ) as usize];
            (3, [w0, w1, w2])
        }
        [b0, b1, b2, b3] => {
            let x = u32::from_le_bytes([b0, b1, b2, b3]);
            let w0 = WORDS[(x % BASE) as usize];
            let w1 = WORDS[((x / BASE) % BASE) as usize];
            let w2 = WORDS[(x / BASE_SQ) as usize];
            (3, [w0, w1, w2])
        }
        _ => unreachable!(),
    }
}

/// Computes the exact ASCII byte length of the mnemonic encoding of `input`, or
/// `None` on `usize` overflow.
#[must_use]
pub const fn encoded_len(input: &[u8]) -> Option<usize> {
    let mut total = 0usize;
    let mut offset = 0usize;
    while offset < input.len() {
        if offset > 0 {
            let Some(t) = total.checked_add(2) else {
                return None;
            };
            total = t;
        }
        let rem = input.len() - offset;
        let chunk_len = if rem < 4 { rem } else { 4 };
        let (count, words) = encode_chunk(subslice(input, offset, offset + chunk_len));
        let mut w = 0;
        while w < count {
            let sep = if w > 0 { 1 } else { 0 };
            let Some(t) = total.checked_add(words[w].len() + sep) else {
                return None;
            };
            total = t;
            w += 1;
        }
        offset += chunk_len;
    }
    Some(total)
}

/// Computes the tight upper bound on the encoded byte length for `raw_len`
/// input bytes, or `None` on `usize` overflow.
#[must_use]
pub const fn max_encoded_len(raw_len: usize) -> Option<usize> {
    if raw_len == 0 {
        return Some(0);
    }
    let groups = raw_len / 4;
    let rem = raw_len % 4;
    let rem_bytes = match rem {
        0 => 0,
        1 => MAX_WORD_LEN,
        2 => MAX_WORD_LEN * 2 + 1,
        _ => MAX_WORD_LEN * 2 + MIN_WORD_LEN + 2,
    };
    let total_groups = groups + if rem > 0 { 1 } else { 0 };
    let Some(group_bytes) = groups.checked_mul(TRIPLE_MAX_LEN) else {
        return None;
    };
    let Some(sep_bytes) = (total_groups - 1).checked_mul(2) else {
        return None;
    };
    let Some(with_rem) = group_bytes.checked_add(rem_bytes) else {
        return None;
    };
    with_rem.checked_add(sep_bytes)
}

/// Computes the tight maximum decoded byte length for `enc_len` mnemonic ASCII
/// bytes.
#[must_use]
pub const fn max_decoded_len(enc_len: usize) -> usize {
    if enc_len == 0 {
        return 0;
    }
    let mut groups = enc_len / 16;
    let mut rem = (enc_len % 16) + 2;
    if rem >= 16 {
        groups += 1;
        rem -= 16;
    }
    let tail = match rem {
        0..=5 => 0,
        6..=10 => 1,
        11..=14 => 2,
        _ => 3,
    };
    groups * 4 + tail
}

/// Encodes `input` into `output`, returning the written ASCII subslice as a
/// `&str`.
///
/// # Errors
///
/// Returns [`EncodeSliceError`] if `output` is shorter than [`encoded_len`].
pub const fn encode_slice<'o>(
    input: &[u8],
    output: &'o mut [u8],
) -> Result<&'o str, EncodeSliceError> {
    let Some(out_len) = encoded_len(input) else {
        return Err(EncodeSliceError);
    };
    if output.len() < out_len {
        return Err(EncodeSliceError);
    }

    let mut offset = 0usize;
    let mut o = 0usize;
    while offset < input.len() {
        if offset > 0 {
            output[o] = b'-';
            output[o + 1] = b'-';
            o += 2;
        }
        let rem = input.len() - offset;
        let chunk_len = if rem < 4 { rem } else { 4 };
        let (count, words) = encode_chunk(subslice(input, offset, offset + chunk_len));
        let mut w = 0;
        while w < count {
            if w > 0 {
                output[o] = b'-';
                o += 1;
            }
            let wb = words[w].as_bytes();
            let mut k = 0;
            while k < wb.len() {
                output[o + k] = wb[k];
                k += 1;
            }
            o += wb.len();
            w += 1;
        }
        offset += chunk_len;
    }

    match core::str::from_utf8(output.split_at(out_len).0) {
        Ok(s) => Ok(s),
        Err(_) => unreachable!(),
    }
}

/// Encodes `input` into a newly allocated mnemonic [`String`].
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[must_use]
pub fn encode(input: impl AsRef<[u8]>) -> String {
    let bytes = input.as_ref();
    let out_len = encoded_len(bytes).expect("mnemonic encoded length overflows usize");
    let mut buf = vec![0u8; out_len];
    encode_slice(bytes, &mut buf).expect("buffer is exact encoded length");
    String::from_utf8(buf).expect("mnemonic dictionary is valid ASCII")
}

/// Encodes `input` into a newly allocated mnemonic [`String`].
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[must_use]
pub fn to_string(input: impl AsRef<[u8]>) -> String { encode(input) }

const fn decode_core(input: &[u8], mut output: Option<&mut [u8]>) -> Result<usize, DecodeError> {
    if input.is_empty() {
        return Ok(0);
    }

    if input[0] == b'-' {
        return Err(DecodeError::InvalidSeparator { offset: 0 });
    }
    if !input[0].is_ascii_lowercase() {
        return Err(DecodeError::InvalidByte {
            offset: 0,
            byte: input[0],
        });
    }

    let mut pos = 0usize;
    let mut out_pos = 0usize;
    let mut acc = 0u32;
    let mut state = 0u8;
    let mut last_word_offset;

    loop {
        let word_offset = pos;
        pos += 1;
        while pos < input.len() && input[pos].is_ascii_lowercase() {
            pos += 1;
        }
        if pos < input.len() && input[pos] != b'-' {
            return Err(DecodeError::InvalidByte {
                offset: pos,
                byte: input[pos],
            });
        }

        let Some(idx) = word_index_bytes(subslice(input, word_offset, pos)) else {
            return Err(DecodeError::UnrecognizedWord {
                offset: word_offset,
            });
        };
        let index = idx as u32;

        if state == 3 {
            return Err(DecodeError::DataPastRemainder {
                offset: word_offset,
            });
        }
        if index >= BASE && state != 2 {
            return Err(DecodeError::UnexpectedRemainderWord {
                offset: word_offset,
            });
        }

        match state {
            0 => {
                acc = index;
                state = 1;
            }
            1 => {
                acc += index * BASE;
                state = 2;
            }
            2 if index >= BASE => {
                let val = acc + (index - BASE) * BASE_SQ;
                if val > 0x00FF_FFFF {
                    return Err(DecodeError::InvalidRemainderValue {
                        bits: 24,
                        offset: word_offset,
                    });
                }
                acc = val;
                state = 3;
            }
            2 => {
                let Some(hi) = index.checked_mul(BASE_SQ) else {
                    return Err(DecodeError::InvalidGroupValue {
                        offset: word_offset,
                    });
                };
                let Some(val) = acc.checked_add(hi) else {
                    return Err(DecodeError::InvalidGroupValue {
                        offset: word_offset,
                    });
                };
                let [b0, b1, b2, b3] = val.to_le_bytes();
                if let Some(ref mut buf) = output {
                    buf[out_pos] = b0;
                    buf[out_pos + 1] = b1;
                    buf[out_pos + 2] = b2;
                    buf[out_pos + 3] = b3;
                }
                out_pos += 4;
                acc = 0;
                state = 0;
            }
            _ => unreachable!(),
        }

        last_word_offset = word_offset;

        if pos == input.len() {
            break;
        }

        let expected_hyphens = if matches!(state, 0 | 3) { 2 } else { 1 };
        let sep_start = pos;
        while pos < input.len() && input[pos] == b'-' {
            pos += 1;
        }
        let actual_hyphens = pos - sep_start;

        if actual_hyphens > expected_hyphens {
            return Err(DecodeError::InvalidSeparator {
                offset: sep_start + expected_hyphens,
            });
        }
        if pos == input.len() {
            return Err(DecodeError::InvalidSeparator { offset: sep_start });
        }
        if !input[pos].is_ascii_lowercase() {
            return Err(DecodeError::InvalidByte {
                offset: pos,
                byte: input[pos],
            });
        }
        if actual_hyphens < expected_hyphens {
            return Err(DecodeError::InvalidSeparator { offset: sep_start });
        }
    }

    match state {
        0 => {}
        1 => {
            if acc > 0xFF {
                return Err(DecodeError::InvalidRemainderValue {
                    bits: 8,
                    offset: last_word_offset,
                });
            }
            if let Some(ref mut buf) = output {
                buf[out_pos] = acc as u8;
            }
            out_pos += 1;
        }
        2 => {
            if acc > 0xFFFF {
                return Err(DecodeError::InvalidRemainderValue {
                    bits: 16,
                    offset: last_word_offset,
                });
            }
            let [b0, b1, ..] = acc.to_le_bytes();
            if let Some(ref mut buf) = output {
                buf[out_pos] = b0;
                buf[out_pos + 1] = b1;
            }
            out_pos += 2;
        }
        3 => {
            let [b0, b1, b2, _] = acc.to_le_bytes();
            if let Some(ref mut buf) = output {
                buf[out_pos] = b0;
                buf[out_pos + 1] = b1;
                buf[out_pos + 2] = b2;
            }
            out_pos += 3;
        }
        _ => unreachable!(),
    }

    Ok(out_pos)
}

/// Validates `input` as canonical mnemonic text and returns its exact decoded
/// byte length.
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` is malformed or non-canonical.
pub const fn decoded_len(input: &[u8]) -> Result<usize, DecodeError> { decode_core(input, None) }

/// Decodes canonical mnemonic `input` into `output`, returning the written byte
/// subslice.
///
/// Leaves `output` completely unmodified on any error.
///
/// # Errors
///
/// Returns [`DecodeSliceError::Decode`] if `input` is malformed or
/// non-canonical, or [`DecodeSliceError::OutputSliceTooSmall`] if `input` is
/// valid mnemonic text whose decoded representation exceeds `output.len()`.
pub const fn decode_slice<'o>(
    input: &[u8],
    output: &'o mut [u8],
) -> Result<&'o [u8], DecodeSliceError> {
    let out_len = match decoded_len(input) {
        Ok(len) => len,
        Err(err) => return Err(DecodeSliceError::Decode(err)),
    };
    if output.len() < out_len {
        return Err(DecodeSliceError::OutputSliceTooSmall);
    }
    if out_len == 0 {
        return Ok(output.split_at(0).0);
    }
    match decode_core(input, Some(output)) {
        Ok(written) => Ok(output.split_at(written).0),
        Err(_) => unreachable!(),
    }
}

/// Decodes canonical mnemonic `input` into a newly allocated [`Vec<u8>`].
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` contains invalid characters, malformed
/// separators, unrecognized words, misplaced remainder words, or non-canonical
/// integer values.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn decode(input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    let bytes = input.as_ref();
    let out_len = decoded_len(bytes)?;
    let mut buf = vec![0u8; out_len];
    if out_len > 0 {
        match decode_core(bytes, Some(&mut buf)) {
            Ok(_) => {}
            Err(_) => unreachable!("input validated and sized via decoded_len"),
        }
    }
    Ok(buf)
}

#[cfg(feature = "amplify_io")]
fn write_group<W: Write>(group: &[u8], wrote_any: &mut bool, writer: &mut W) -> IoResult<usize> {
    let mut n = 0usize;
    if *wrote_any {
        writer.write_all(b"--")?;
        n += 2;
    }
    let (count, words) = encode_chunk(group);
    for (w_idx, word) in words[..count].iter().enumerate() {
        if w_idx > 0 {
            writer.write_all(b"-")?;
            n += 1;
        }
        writer.write_all(word.as_bytes())?;
        n += word.len();
    }
    *wrote_any = true;
    Ok(n)
}

#[cfg(feature = "amplify_io")]
struct StreamEncoder {
    buf: [u8; 4],
    fill: usize,
    wrote_any: bool,
    written: usize,
}

#[cfg(feature = "amplify_io")]
impl StreamEncoder {
    const fn new() -> Self {
        Self {
            buf: [0u8; 4],
            fill: 0,
            wrote_any: false,
            written: 0,
        }
    }

    fn feed<W: Write>(&mut self, mut chunk: &[u8], writer: &mut W) -> IoResult<()> {
        while !chunk.is_empty() {
            let take = chunk.len().min(4 - self.fill);
            self.buf[self.fill..self.fill + take].copy_from_slice(&chunk[..take]);
            self.fill += take;
            chunk = &chunk[take..];

            if self.fill == 4 {
                let n = write_group(&self.buf, &mut self.wrote_any, writer)?;
                self.written = self
                    .written
                    .checked_add(n)
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                self.fill = 0;
            }
        }
        Ok(())
    }

    fn finish<W: Write>(mut self, writer: &mut W) -> IoResult<usize> {
        if self.fill > 0 {
            let n = write_group(&self.buf[..self.fill], &mut self.wrote_any, writer)?;
            self.written = self
                .written
                .checked_add(n)
                .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
        }
        Ok(self.written)
    }
}

#[cfg(feature = "amplify_io")]
pub(crate) struct StreamDecoder {
    word_buf: [u8; MAX_WORD_LEN],
    word_len: usize,
    word_too_long: bool,
    word_offset: usize,
    last_word_offset: usize,
    acc: u32,
    state: u8,
    started: bool,
    in_sep: bool,
    sep_start: usize,
    sep_count: usize,
    pos: usize,
    out_pos: usize,
}

#[cfg(feature = "amplify_io")]
impl StreamDecoder {
    pub(crate) const fn new() -> Self {
        Self {
            word_buf: [0u8; MAX_WORD_LEN],
            word_len: 0,
            word_too_long: false,
            word_offset: 0,
            last_word_offset: 0,
            acc: 0,
            state: 0,
            started: false,
            in_sep: false,
            sep_start: 0,
            sep_count: 0,
            pos: 0,
            out_pos: 0,
        }
    }

    fn flush_word<E: From<DecodeError> + From<IoError>>(
        &mut self,
        emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.word_too_long {
            return Err(DecodeError::UnrecognizedWord {
                offset: self.word_offset,
            }
            .into());
        }
        let Some(idx) = word_index_bytes(&self.word_buf[..self.word_len]) else {
            return Err(DecodeError::UnrecognizedWord {
                offset: self.word_offset,
            }
            .into());
        };
        let index = idx as u32;

        if self.state == 3 {
            return Err(DecodeError::DataPastRemainder {
                offset: self.word_offset,
            }
            .into());
        }
        if index >= BASE && self.state != 2 {
            return Err(DecodeError::UnexpectedRemainderWord {
                offset: self.word_offset,
            }
            .into());
        }

        match self.state {
            0 => {
                self.acc = index;
                self.state = 1;
            }
            1 => {
                self.acc += index * BASE;
                self.state = 2;
            }
            2 if index >= BASE => {
                let val = self.acc + (index - BASE) * BASE_SQ;
                if val > 0x00FF_FFFF {
                    return Err(DecodeError::InvalidRemainderValue {
                        bits: 24,
                        offset: self.word_offset,
                    }
                    .into());
                }
                self.acc = val;
                self.state = 3;
            }
            2 => {
                let Some(hi) = index.checked_mul(BASE_SQ) else {
                    return Err(DecodeError::InvalidGroupValue {
                        offset: self.word_offset,
                    }
                    .into());
                };
                let Some(val) = self.acc.checked_add(hi) else {
                    return Err(DecodeError::InvalidGroupValue {
                        offset: self.word_offset,
                    }
                    .into());
                };
                let next_out = self
                    .out_pos
                    .checked_add(4)
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                let bytes = val.to_le_bytes();
                emit(&bytes)?;
                self.out_pos = next_out;
                self.acc = 0;
                self.state = 0;
            }
            _ => unreachable!(),
        }

        self.last_word_offset = self.word_offset;
        Ok(())
    }

    pub(crate) fn feed_with<E: From<DecodeError> + From<IoError>>(
        &mut self,
        chunk: &[u8],
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        for &b in chunk {
            let next_pos = self
                .pos
                .checked_add(1)
                .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
            if !self.started {
                if b == b'-' {
                    return Err(DecodeError::InvalidSeparator { offset: self.pos }.into());
                }
                if !b.is_ascii_lowercase() {
                    return Err(DecodeError::InvalidByte {
                        offset: self.pos,
                        byte: b,
                    }
                    .into());
                }
                self.started = true;
                self.word_offset = self.pos;
                self.word_buf[0] = b;
                self.word_len = 1;
                self.word_too_long = false;
            } else if self.in_sep {
                let expected_hyphens = if matches!(self.state, 0 | 3) { 2 } else { 1 };
                if b == b'-' {
                    self.sep_count += 1;
                    if self.sep_count > expected_hyphens {
                        return Err(DecodeError::InvalidSeparator { offset: self.pos }.into());
                    }
                } else if b.is_ascii_lowercase() {
                    if self.sep_count < expected_hyphens {
                        return Err(DecodeError::InvalidSeparator {
                            offset: self.sep_start,
                        }
                        .into());
                    }
                    self.in_sep = false;
                    self.word_offset = self.pos;
                    self.word_buf[0] = b;
                    self.word_len = 1;
                    self.word_too_long = false;
                } else {
                    return Err(DecodeError::InvalidByte {
                        offset: self.pos,
                        byte: b,
                    }
                    .into());
                }
            } else if b.is_ascii_lowercase() {
                if self.word_len < MAX_WORD_LEN {
                    self.word_buf[self.word_len] = b;
                    self.word_len += 1;
                } else {
                    self.word_too_long = true;
                }
            } else if b == b'-' {
                self.flush_word(&mut emit)?;
                self.in_sep = true;
                self.sep_start = self.pos;
                self.sep_count = 1;
            } else {
                return Err(DecodeError::InvalidByte {
                    offset: self.pos,
                    byte: b,
                }
                .into());
            }
            self.pos = next_pos;
        }
        Ok(())
    }

    pub(crate) fn finish_with<E: From<DecodeError> + From<IoError>>(
        mut self,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        if !self.started {
            return Ok(0);
        }
        if self.in_sep {
            return Err(DecodeError::InvalidSeparator {
                offset: self.sep_start,
            }
            .into());
        }
        self.flush_word(&mut emit)?;

        match self.state {
            0 => {}
            1 => {
                if self.acc > 0xFF {
                    return Err(DecodeError::InvalidRemainderValue {
                        bits: 8,
                        offset: self.last_word_offset,
                    }
                    .into());
                }
                let next_out = self
                    .out_pos
                    .checked_add(1)
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                emit(&[self.acc as u8])?;
                self.out_pos = next_out;
            }
            2 => {
                if self.acc > 0xFFFF {
                    return Err(DecodeError::InvalidRemainderValue {
                        bits: 16,
                        offset: self.last_word_offset,
                    }
                    .into());
                }
                let next_out = self
                    .out_pos
                    .checked_add(2)
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                let [b0, b1, ..] = self.acc.to_le_bytes();
                emit(&[b0, b1])?;
                self.out_pos = next_out;
            }
            3 => {
                let next_out = self
                    .out_pos
                    .checked_add(3)
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                let [b0, b1, b2, _] = self.acc.to_le_bytes();
                emit(&[b0, b1, b2])?;
                self.out_pos = next_out;
            }
            _ => unreachable!(),
        }

        Ok(self.out_pos)
    }
}

/// Streams mnemonic-encoded ASCII words for `input` directly into `writer`
/// without heap allocation, returning the number of ASCII bytes written.
///
/// # Errors
///
/// Returns an [`IoError`] if `writer` fails or if the encoded length overflows
/// `usize`.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub fn encode_to<W: Write>(input: &[u8], writer: &mut W) -> IoResult<usize> {
    if encoded_len(input).is_none() {
        return Err(IoError::from_kind(ErrorKind::InvalidInput));
    }
    let mut wrote_any = false;
    let mut written = 0usize;
    for chunk in input.chunks(4) {
        written += write_group(chunk, &mut wrote_any, writer)?;
    }
    Ok(written)
}

/// Streams raw bytes from `reader`, encodes them as mnemonic words with a
/// 4-byte stack buffer, and writes ASCII output to `writer`, returning the
/// number of encoded bytes written.
///
/// # Errors
///
/// Propagates any [`IoError`] returned by `reader` or `writer`.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub fn encode_reader<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> IoResult<usize> {
    let mut encoder = StreamEncoder::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = read_chunk(reader, &mut chunk)?;
        if n == 0 {
            break;
        }
        encoder.feed(&chunk[..n], writer)?;
    }
    encoder.finish(writer)
}

/// Validates canonical mnemonic `input` and streams decoded bytes directly into
/// `writer` without heap allocation, returning the number of decoded bytes
/// written.
///
/// Syntax and canonical group values are verified across `input` before writing
/// any bytes to `writer`.
///
/// # Errors
///
/// Returns [`DecodeIoError::Decode`] if `input` is invalid mnemonic text, or
/// [`DecodeIoError::Io`] if writing to `writer` fails.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub fn decode_to<W: Write>(input: &[u8], writer: &mut W) -> Result<usize, DecodeIoError> {
    let _ = decoded_len(input)?;
    let mut decoder = StreamDecoder::new();
    decoder.feed_with(input, |bytes| {
        writer.write_all(bytes)?;
        Ok::<_, DecodeIoError>(())
    })?;
    decoder.finish_with(|bytes| {
        writer.write_all(bytes)?;
        Ok::<_, DecodeIoError>(())
    })
}

/// Streams canonical mnemonic text from `reader`, decodes words on a fixed
/// 7-byte word buffer, and writes decoded bytes to `writer`, returning the
/// number of decoded bytes written.
///
/// # Errors
///
/// Returns [`DecodeIoError::Decode`] if the mnemonic stream is malformed, or
/// [`DecodeIoError::Io`] if reading or writing fails.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub fn decode_reader<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<usize, DecodeIoError> {
    let mut decoder = StreamDecoder::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = read_chunk(reader, &mut chunk)?;
        if n == 0 {
            break;
        }
        decoder.feed_with(&chunk[..n], |bytes| {
            writer.write_all(bytes)?;
            Ok::<_, DecodeIoError>(())
        })?;
    }
    decoder.finish_with(|bytes| {
        writer.write_all(bytes)?;
        Ok::<_, DecodeIoError>(())
    })
}

/// Stack-allocated, zero-allocation three-word mnemonic for a 4-byte (`u32`)
/// value.
#[must_use]
#[derive(Copy, Clone)]
pub struct WordTriple {
    buf: [u8; TRIPLE_MAX_LEN],
    len: u8,
}

impl WordTriple {
    /// Encodes a 4-byte little-endian value into a stack-allocated three-word
    /// mnemonic.
    pub const fn encode(bytes: [u8; 4]) -> Self {
        let mut buf = [0u8; TRIPLE_MAX_LEN];
        let len = match encode_slice(&bytes, &mut buf) {
            Ok(s) => s.len() as u8,
            Err(_) => unreachable!(),
        };
        Self { buf, len }
    }

    /// Encodes `value` (in little-endian byte order) into a stack-allocated
    /// three-word mnemonic.
    pub const fn from_u32_le(value: u32) -> Self { Self::encode(value.to_le_bytes()) }

    /// Returns the encoded mnemonic as a `&str`.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    }

    /// Returns the encoded mnemonic ASCII bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] { self.buf.split_at(self.len as usize).0 }

    /// Returns the byte length of this encoded three-word mnemonic (`14..=23`).
    #[must_use]
    pub const fn len(&self) -> usize { self.len as usize }

    /// Returns `false` because a 4-byte mnemonic always contains three
    /// non-empty words.
    #[must_use]
    pub const fn is_empty(&self) -> bool { self.len == 0 }
}

impl Deref for WordTriple {
    type Target = str;

    fn deref(&self) -> &Self::Target { self.as_str() }
}

impl AsRef<str> for WordTriple {
    fn as_ref(&self) -> &str { self.as_str() }
}

impl AsRef<[u8]> for WordTriple {
    fn as_ref(&self) -> &[u8] { self.as_bytes() }
}

impl PartialEq for WordTriple {
    fn eq(&self, other: &Self) -> bool { self.as_str() == other.as_str() }
}

impl Eq for WordTriple {}

impl PartialOrd for WordTriple {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

impl Ord for WordTriple {
    fn cmp(&self, other: &Self) -> Ordering { self.as_str().cmp(other.as_str()) }
}

impl Hash for WordTriple {
    fn hash<H: Hasher>(&self, state: &mut H) { self.as_str().hash(state); }
}

impl Debug for WordTriple {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { Debug::fmt(self.as_str(), f) }
}

impl Display for WordTriple {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}

/// Zero-allocation [`Display`] adapter for formatting byte slices as mnemonic
/// word sequences.
#[must_use]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct MnemonicDisplay<'a> {
    data: &'a [u8],
}

impl Display for MnemonicDisplay<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for (group_idx, chunk) in self.data.chunks(4).enumerate() {
            if group_idx > 0 {
                f.write_str("--")?;
            }
            let (count, words) = encode_chunk(chunk);
            for (w_idx, word) in words[..count].iter().enumerate() {
                if w_idx > 0 {
                    f.write_str("-")?;
                }
                f.write_str(word)?;
            }
        }
        Ok(())
    }
}

/// Wraps `data` in a zero-allocation [`MnemonicDisplay`] formatter.
pub const fn display(data: &[u8]) -> MnemonicDisplay<'_> { MnemonicDisplay { data } }

#[cfg(test)]
mod tests {
    use core::fmt::Write;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    use super::*;

    struct StackStr<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> StackStr<N> {
        const fn new() -> Self {
            Self {
                buf: [0; N],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).expect("valid UTF-8")
        }
    }

    impl<const N: usize> Write for StackStr<N> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let bytes = s.as_bytes();
            if bytes.len() > N - self.len {
                return Err(fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }

    fn format_display<const N: usize>(value: impl Display) -> StackStr<N> {
        let mut out = StackStr::new();
        write!(&mut out, "{value}").expect("stack buffer fits formatted output");
        out
    }

    fn format_debug<const N: usize>(value: impl Debug) -> StackStr<N> {
        let mut out = StackStr::new();
        write!(&mut out, "{value:?}").expect("stack buffer fits debug output");
        out
    }

    fn decode_stack<const N: usize>(input: &[u8]) -> Result<usize, DecodeError> {
        let mut out = [0u8; N];
        match decoded_len(input) {
            Ok(n) => {
                let slice = decode_slice(input, &mut out).expect("stack decode buffer fits");
                assert_eq!(slice.len(), n);
                Ok(n)
            }
            Err(err) => {
                assert_eq!(decode_slice(input, &mut out), Err(DecodeSliceError::Decode(err)));
                Err(err)
            }
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn classic_vectors_and_streaming_display() {
        let mut enc_buf = [0u8; 64];
        let mut dec_buf = [0u8; 16];

        let bytes = [101, 2, 240, 6, 108, 11, 20, 97];
        let expected = "digital-apollo-aroma--rival-artist-rebel";
        assert_eq!(encode_slice(&bytes, &mut enc_buf), Ok(expected));
        assert_eq!(format_display::<64>(display(&bytes)).as_str(), expected);
        assert_eq!(decode_slice(expected.as_bytes(), &mut dec_buf), Ok(bytes.as_slice()));

        let bytes_24 = [0x01, 0xE2, 0x40];
        let expected_24 = "consul-quiet-fax";
        assert_eq!(encode_slice(&bytes_24, &mut enc_buf), Ok(expected_24));
        assert_eq!(format_display::<64>(display(&bytes_24)).as_str(), expected_24);
        assert_eq!(decode_slice(expected_24.as_bytes(), &mut dec_buf), Ok(bytes_24.as_slice()));

        assert_eq!(encode_slice(b"", &mut enc_buf), Ok(""));
        assert_eq!(format_display::<16>(display(b"")).as_str(), "");
        assert_eq!(format_display::<16>(display(&[0u8])).as_str(), "academy");
        assert_eq!(decode_slice(b"", &mut dec_buf), Ok([].as_slice()));
        assert_eq!(word_count(0), 0);
        assert_eq!(word_count(1), 1);
        assert_eq!(word_count(2), 2);
        assert_eq!(word_count(3), 3);
        assert_eq!(word_count(4), 3);
        assert_eq!(word_count(5), 4);
        assert_eq!(max_encoded_len(0), Some(0));
        assert_eq!(max_encoded_len(usize::MAX), None);
        assert_eq!(max_encoded_len((usize::MAX / TRIPLE_MAX_LEN) * 4 + 1), None);
        assert_eq!(max_encoded_len((usize::MAX / TRIPLE_MAX_LEN) * 4), None);
        assert_eq!(max_decoded_len(0), 0);

        let mut raw_buf = [0u8; 140];
        let mut large_enc = [0u8; 1024];
        let mut large_dec = [0u8; 140];
        for len in 0..=140 {
            for (i, slot) in raw_buf[..len].iter_mut().enumerate() {
                *slot = u8::try_from((i * 53 + 19) & 0xFF).expect("masked to u8");
            }
            let input = &raw_buf[..len];
            let enc = encode_slice(input, &mut large_enc).expect("stack buffer fits");
            assert_eq!(format_display::<1024>(display(input)).as_str(), enc);
            assert_eq!(encoded_len(input), Some(enc.len()));
            assert!(enc.len() <= max_encoded_len(len).expect("no overflow"));
            assert_eq!(decoded_len(enc.as_bytes()), Ok(len));
            assert!(len <= max_decoded_len(enc.len()));
            assert_eq!(decode_slice(enc.as_bytes(), &mut large_dec), Ok(input));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn const_codec_and_word_triple() {
        const TRIPLE: WordTriple = WordTriple::encode([0xBD, 0x8E, 0x9F, 0xE9]);
        const DEC: [u8; 4] = {
            let mut out = [0u8; 4];
            match decode_slice(TRIPLE.as_bytes(), &mut out) {
                Ok(_) => out,
                Err(_) => panic!("const decode failed"),
            }
        };
        assert_eq!(DEC, [0xBD, 0x8E, 0x9F, 0xE9]);
        assert!(!TRIPLE.is_empty());
        assert_eq!(TRIPLE.len(), TRIPLE.as_str().len());
        let mut enc_buf = [0u8; TRIPLE_MAX_LEN];
        assert_eq!(
            format_display::<TRIPLE_MAX_LEN>(TRIPLE).as_str(),
            encode_slice(&[0xBD, 0x8E, 0x9F, 0xE9], &mut enc_buf).expect("fits")
        );
        assert_eq!(
            format_debug::<32>(TRIPLE).as_str(),
            format_debug::<32>(TRIPLE.as_str()).as_str()
        );
        assert_eq!(TRIPLE, WordTriple::from_u32_le(u32::from_le_bytes([0xBD, 0x8E, 0x9F, 0xE9])));
        assert!(WordTriple::encode([0, 0, 0, 0]) < WordTriple::encode([1, 0, 0, 0]));
        assert_eq!(
            WordTriple::encode([0, 0, 0, 0]).partial_cmp(&WordTriple::encode([1, 0, 0, 0])),
            Some(Ordering::Less)
        );
        assert_eq!(WordTriple::encode([0, 0, 0, 0]).len(), TRIPLE_MAX_LEN);
        assert_eq!(Deref::deref(&TRIPLE), TRIPLE.as_str());
        let as_str_ref: &str = TRIPLE.as_ref();
        assert_eq!(as_str_ref, TRIPLE.as_str());
        let as_bytes_ref: &[u8] = TRIPLE.as_ref();
        assert_eq!(as_bytes_ref, TRIPLE.as_bytes());

        struct TestHasher(u64);
        impl Hasher for TestHasher {
            fn finish(&self) -> u64 { self.0 }
            fn write(&mut self, bytes: &[u8]) {
                for &b in bytes {
                    self.0 = self.0.wrapping_mul(131).wrapping_add(u64::from(b));
                }
            }
        }
        let mut h1 = TestHasher(0);
        let mut h2 = TestHasher(0);
        TRIPLE.hash(&mut h1);
        TRIPLE.as_str().hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());

        const IDX_ACADEMY: Option<u16> = word_index("academy");
        const IDX_YES: Option<u16> = word_index("yes");
        const IDX_NONE: Option<u16> = word_index("notaword");
        assert_eq!(IDX_ACADEMY, Some(0));
        assert_eq!(IDX_YES, Some(1632));
        assert_eq!(IDX_NONE, None);

        // Runtime binary-search misses including prefix/extension length
        // comparisons.
        assert_eq!(word_index(""), None);
        assert_eq!(word_index("ab"), None);
        assert_eq!(word_index("academ"), None);
        assert_eq!(word_index("adams"), None);
        assert_eq!(word_index("aaa"), None);
        assert_eq!(word_index("zzzz"), None);
        assert_eq!(word_index("notaword"), None);

        for (i, &w) in WORDS.iter().enumerate() {
            assert_eq!(word_index(w), Some(u16::try_from(i).expect("fits u16")));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn boundary_bijection_checks() {
        let mut enc_buf = [0u8; 32];
        let mut dec_buf = [0u8; 4];

        // Exhaustive 8-bit round-trip
        for b in 0u8..=u8::MAX {
            let enc = encode_slice(&[b], &mut enc_buf).expect("fits");
            assert_eq!(enc, WORDS[b as usize]);
            assert_eq!(decode_slice(enc.as_bytes(), &mut dec_buf), Ok([b].as_slice()));
        }

        // Key 16-bit boundaries
        for v in [0u16, 1, 255, 256, 1625, 1626, 3251, 3252, u16::MAX - 1, u16::MAX] {
            let raw = v.to_le_bytes();
            let enc = encode_slice(&raw, &mut enc_buf).expect("fits");
            assert_eq!(decode_slice(enc.as_bytes(), &mut dec_buf), Ok(raw.as_slice()));
        }

        // Key 24-bit boundaries (including max 0xFFFFFF = 6 * 1626^2 + 913_959)
        for v in [
            0u32,
            1,
            1625,
            1626,
            BASE_SQ - 1,
            BASE_SQ,
            6 * BASE_SQ - 1,
            6 * BASE_SQ,
            0x00FF_FFFE,
            0x00FF_FFFF,
        ] {
            let [b0, b1, b2, _] = v.to_le_bytes();
            let raw = [b0, b1, b2];
            let enc = encode_slice(&raw, &mut enc_buf).expect("fits");
            assert_eq!(decode_slice(enc.as_bytes(), &mut dec_buf), Ok(raw.as_slice()));
        }

        // Key 32-bit boundaries (including u32::MAX = 1624 * 1626^2 +
        // 1_312_671)
        for v in [0u32, 1, BASE_SQ - 1, BASE_SQ, 1624 * BASE_SQ, u32::MAX - 1, u32::MAX] {
            let raw = v.to_le_bytes();
            let enc = encode_slice(&raw, &mut enc_buf).expect("fits");
            assert_eq!(decode_slice(enc.as_bytes(), &mut dec_buf), Ok(raw.as_slice()));
        }

        // Tightness of `max_decoded_len` using shortest 4-letter base word
        // "adam" (index 4) and 3-letter remainder word "ego" (index 1626).
        assert_eq!(max_decoded_len("adam".len()), 1);
        assert_eq!(max_decoded_len("adam-adam".len()), 2);
        assert_eq!(max_decoded_len("adam-adam-ego".len()), 3);
        assert_eq!(max_decoded_len("adam-adam-adam".len()), 4);
        assert_eq!(max_decoded_len("adam-adam-adam--adam".len()), 5);
        assert_eq!(max_decoded_len("adam-adam-adam--adam-adam".len()), 6);
        assert_eq!(max_decoded_len("adam-adam-adam--adam-adam-ego".len()), 7);
        assert_eq!(max_decoded_len("adam-adam-adam--adam-adam-adam".len()), 8);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn strict_canonical_rejections_and_slice_bounds() {
        assert_eq!(decode_stack::<4>(b"academy"), Ok(1));

        // 8-bit remainder overflow: index 256 > 0xFF
        assert_eq!(
            decode_stack::<16>(WORDS[256].as_bytes()),
            Err(DecodeError::InvalidRemainderValue { bits: 8, offset: 0 })
        );

        // 16-bit remainder overflow: 65_536 = 496 + 40 * 1626 > 0xFFFF
        let mut overflow_16 = StackStr::<32>::new();
        write!(&mut overflow_16, "{}-{}", WORDS[496], WORDS[40]).expect("fits");
        assert_eq!(
            decode_stack::<16>(overflow_16.as_str().as_bytes()),
            Err(DecodeError::InvalidRemainderValue {
                bits: 16,
                offset: WORDS[496].len() + 1,
            })
        );

        // 24-bit remainder overflow (upstream bug regression):
        // 0xFFFFFF + 1 = 16_777_216 = 6 * 1626^2 + 913_960; 913_960 = 148 + 562
        // * 1626
        let mut overflow_24_edge = StackStr::<32>::new();
        write!(&mut overflow_24_edge, "{}-{}-yes", WORDS[148], WORDS[562]).expect("fits");
        assert_eq!(
            decode_stack::<16>(overflow_24_edge.as_str().as_bytes()),
            Err(DecodeError::InvalidRemainderValue {
                bits: 24,
                offset: WORDS[148].len() + 1 + WORDS[562].len() + 1,
            })
        );
        assert_eq!(
            decode_stack::<16>(b"zoom-zoom-yes"),
            Err(DecodeError::InvalidRemainderValue {
                bits: 24,
                offset: 10,
            })
        );

        // 32-bit group overflow: index 1625 ("amen") in 3rd slot, and index
        // 1624 ("verbal") with low = 1_312_672 = 492 + 807 * 1626
        assert_eq!(
            decode_stack::<16>(b"academy-academy-amen"),
            Err(DecodeError::InvalidGroupValue { offset: 16 })
        );
        let mut overflow_32_edge = StackStr::<32>::new();
        write!(&mut overflow_32_edge, "{}-{}-verbal", WORDS[492], WORDS[807]).expect("fits");
        assert_eq!(
            decode_stack::<16>(overflow_32_edge.as_str().as_bytes()),
            Err(DecodeError::InvalidGroupValue {
                offset: WORDS[492].len() + 1 + WORDS[807].len() + 1,
            })
        );

        // Misplaced 24-bit remainder word and trailing data past 24-bit
        // remainder
        assert_eq!(
            decode_stack::<16>(b"ego"),
            Err(DecodeError::UnexpectedRemainderWord { offset: 0 })
        );
        assert_eq!(
            decode_stack::<16>(b"academy-ego"),
            Err(DecodeError::UnexpectedRemainderWord { offset: 8 })
        );
        assert_eq!(
            decode_stack::<16>(b"consul-quiet-fax--academy"),
            Err(DecodeError::DataPastRemainder { offset: 18 })
        );

        // Unrecognized words
        assert_eq!(decode_stack::<16>(b"aa"), Err(DecodeError::UnrecognizedWord { offset: 0 }));
        assert_eq!(
            decode_stack::<16>(b"notaword"),
            Err(DecodeError::UnrecognizedWord { offset: 0 })
        );
        assert_eq!(
            decode_stack::<16>(b"academy-notaword"),
            Err(DecodeError::UnrecognizedWord { offset: 8 })
        );

        // Malformed hyphen separators
        assert_eq!(decode_stack::<16>(b"-"), Err(DecodeError::InvalidSeparator { offset: 0 }));
        assert_eq!(
            decode_stack::<16>(b"-academy"),
            Err(DecodeError::InvalidSeparator { offset: 0 })
        );
        assert_eq!(
            decode_stack::<16>(b"academy-"),
            Err(DecodeError::InvalidSeparator { offset: 7 })
        );
        assert_eq!(
            decode_stack::<16>(b"academy--acrobat"),
            Err(DecodeError::InvalidSeparator { offset: 8 })
        );
        assert_eq!(
            decode_stack::<16>(b"digital-apollo-aroma-rival-artist-rebel"),
            Err(DecodeError::InvalidSeparator { offset: 20 })
        );
        assert_eq!(
            decode_stack::<16>(b"digital-apollo-aroma---rival-artist-rebel"),
            Err(DecodeError::InvalidSeparator { offset: 22 })
        );
        assert_eq!(
            decode_stack::<16>(b"digital-apollo-aroma--"),
            Err(DecodeError::InvalidSeparator { offset: 20 })
        );

        // Invalid bytes (uppercase, punctuation, whitespace, NUL, non-ASCII)
        assert_eq!(
            decode_stack::<16>(b"Academy"),
            Err(DecodeError::InvalidByte {
                offset: 0,
                byte: b'A',
            })
        );
        assert_eq!(
            decode_stack::<16>(b"academy:acrobat"),
            Err(DecodeError::InvalidByte {
                offset: 7,
                byte: b':',
            })
        );
        assert_eq!(
            decode_stack::<16>(b"academy acrobat"),
            Err(DecodeError::InvalidByte {
                offset: 7,
                byte: b' ',
            })
        );
        assert_eq!(
            decode_stack::<16>(b"academy-:"),
            Err(DecodeError::InvalidByte {
                offset: 8,
                byte: b':',
            })
        );
        assert_eq!(
            decode_stack::<16>(b"acad\xFFmy"),
            Err(DecodeError::InvalidByte {
                offset: 4,
                byte: 0xFF,
            })
        );

        // Slice bounds checks & output immutability on error
        let mut tiny_enc = [0u8; 5];
        assert_eq!(encode_slice(&[0], &mut tiny_enc), Err(EncodeSliceError));
        assert_eq!(
            format_display::<64>(&EncodeSliceError).as_str(),
            "output slice is too small for mnemonic encoding"
        );
        let _: &dyn core::error::Error = &EncodeSliceError;

        let mut tiny_dec = [0xAAu8; 3];
        assert_eq!(
            decode_slice(b"academy-academy-academy", &mut tiny_dec),
            Err(DecodeSliceError::OutputSliceTooSmall)
        );
        assert_eq!(tiny_dec, [0xAAu8; 3], "output slice untouched on overflow");

        assert_eq!(
            decode_slice(b"academy:academy-academy", &mut tiny_dec),
            Err(DecodeSliceError::Decode(DecodeError::InvalidByte {
                offset: 7,
                byte: b':',
            }))
        );
        assert_eq!(tiny_dec, [0xAAu8; 3], "output slice untouched on decode error");

        // MnemonicDisplay propagates fmt::Error on every word, '-', and '--'
        // write.
        struct LimitedFmt {
            rem: usize,
        }
        impl Write for LimitedFmt {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                if s.len() > self.rem {
                    return Err(fmt::Error);
                }
                self.rem -= s.len();
                Ok(())
            }
        }
        let sample = [101, 2, 240, 6, 108, 11, 20, 97];
        for limit in 0..40 {
            let mut w = LimitedFmt { rem: limit };
            assert_eq!(write!(&mut w, "{}", display(&sample)), Err(fmt::Error));
        }
        let mut exact_w = LimitedFmt { rem: 40 };
        assert_eq!(write!(&mut exact_w, "{}", display(&sample)), Ok(()));
        let mut tiny_str = StackStr::<4>::new();
        assert_eq!(write!(&mut tiny_str, "{}", display(&[0])), Err(fmt::Error));

        // Error Display / core::error::Error implementations across all
        // variants.
        for err in [
            DecodeError::InvalidByte {
                offset: 0,
                byte: b'!',
            },
            DecodeError::InvalidSeparator { offset: 0 },
            DecodeError::UnrecognizedWord { offset: 0 },
            DecodeError::UnexpectedRemainderWord { offset: 0 },
            DecodeError::DataPastRemainder { offset: 18 },
            DecodeError::InvalidGroupValue { offset: 16 },
            DecodeError::InvalidRemainderValue { bits: 8, offset: 0 },
        ] {
            let slice_err = DecodeSliceError::from(err);
            let as_err: &dyn core::error::Error = &slice_err;
            assert_eq!(
                format_display::<128>(as_err).as_str(),
                format_display::<128>(&err).as_str()
            );
        }
        let small_err: &dyn core::error::Error = &DecodeSliceError::OutputSliceTooSmall;
        assert_eq!(
            format_display::<96>(small_err).as_str(),
            "output slice is too small for decoded mnemonic data."
        );
    }

    #[cfg(feature = "amplify_io")]
    struct PartialReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        interrupt_next: bool,
    }

    #[cfg(feature = "amplify_io")]
    impl<'a> PartialReader<'a> {
        const fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                pos: 0,
                step,
                interrupt_next: true,
            }
        }
    }

    #[cfg(feature = "amplify_io")]
    impl Read for PartialReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(IoError::from_kind(ErrorKind::Interrupted));
            }
            self.interrupt_next = true;
            if buf.is_empty() || self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[cfg(feature = "amplify_io")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn streaming_io() {
        use amplify_io::Cursor;

        let mut raw_buf = [0u8; 140];
        let mut expected_enc = [0u8; 1024];

        for len in [0usize, 1, 2, 3, 4, 5, 8, 63, 64, 65, 140] {
            for (i, slot) in raw_buf[..len].iter_mut().enumerate() {
                *slot = u8::try_from((i * 53 + 19) & 0xFF).expect("masked to u8");
            }
            let raw = &raw_buf[..len];
            let expected = encode_slice(raw, &mut expected_enc).expect("fits");

            let mut enc_cur = Cursor::new([0u8; 1024]);
            let wn = encode_to(raw, &mut enc_cur).expect("encode_to");
            assert_eq!(wn, expected.len());
            assert_eq!(&enc_cur.get_ref()[..wn], expected.as_bytes());

            let mut dec_cur = Cursor::new([0u8; 140]);
            let dn = decode_to(expected.as_bytes(), &mut dec_cur).expect("decode_to");
            assert_eq!(dn, raw.len());
            assert_eq!(&dec_cur.get_ref()[..dn], raw);

            let mut r_raw = PartialReader::new(raw, 1);
            let mut enc_cur2 = Cursor::new([0u8; 1024]);
            let wn2 = encode_reader(&mut r_raw, &mut enc_cur2).expect("encode_reader");
            assert_eq!(wn2, expected.len());
            assert_eq!(&enc_cur2.get_ref()[..wn2], expected.as_bytes());

            let mut r_enc = PartialReader::new(expected.as_bytes(), 1);
            let mut dec_cur2 = Cursor::new([0u8; 140]);
            let dn2 = decode_reader(&mut r_enc, &mut dec_cur2).expect("decode_reader");
            assert_eq!(dn2, raw.len());
            assert_eq!(&dec_cur2.get_ref()[..dn2], raw);
        }

        // decode_to validates full mnemonic input before writing to writer.
        let mut untouched = Cursor::new([0xAAu8; 16]);
        assert_eq!(
            decode_to(b"digital-apollo-aroma--notaword", &mut untouched),
            Err(DecodeIoError::Decode(DecodeError::UnrecognizedWord { offset: 22 }))
        );
        assert_eq!(untouched.position(), 0);
        assert_eq!(*untouched.get_ref(), [0xAAu8; 16]);
        assert_eq!(decode_to(b"academy", &mut untouched), Ok(1));
        assert_eq!(untouched.get_ref()[0], 0);

        let mut overflow_16 = StackStr::<32>::new();
        write!(&mut overflow_16, "{}-{}", WORDS[496], WORDS[40]).expect("fits");
        let mut overflow_32_edge = StackStr::<32>::new();
        write!(&mut overflow_32_edge, "{}-{}-verbal", WORDS[492], WORDS[807]).expect("fits");

        // Streaming DecodeError parity across all error variants.
        for bad in [
            "-academy".as_bytes(),
            b"academy-",
            b"academy--acrobat",
            b"digital-apollo-aroma-rival-artist-rebel",
            b"digital-apollo-aroma---rival-artist-rebel",
            b"aa",
            b"zzzz",
            b"notaword",
            b"abcdefgh",
            b"abcdefgh!",
            b"Academy",
            b"academy-:",
            b"fax-quiet-consul",
            b"consul-quiet-fax--academy",
            WORDS[256].as_bytes(),
            overflow_16.as_str().as_bytes(),
            b"zoom-zoom-yes",
            b"academy-academy-amen",
            overflow_32_edge.as_str().as_bytes(),
            b"academy:acrobat",
            b"academy acrobat",
        ] {
            let expected_err = decoded_len(bad).expect_err("slice must reject");
            let mut stream_out = Cursor::new([0u8; 32]);
            let got = decode_reader(&mut PartialReader::new(bad, 1), &mut stream_out)
                .expect_err("stream must reject");
            assert_eq!(got, DecodeIoError::Decode(expected_err), "input: {bad:?}");
            let as_err: &dyn core::error::Error = &got;
            assert_eq!(
                format_display::<128>(as_err).as_str(),
                format_display::<128>(&expected_err).as_str()
            );
        }
        let mut valid_stream_out = Cursor::new([0u8; 32]);
        assert_eq!(
            decode_reader(&mut PartialReader::new(b"academy", 1), &mut valid_stream_out),
            Ok(1)
        );

        // Failing Read / Write propagation and StreamEncoder overflow guards.
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> IoResult<usize> {
                Err(IoError::from_kind(ErrorKind::BrokenPipe))
            }
        }

        let mut short_out = [0u8; 64];
        let sample = [101, 2, 240, 6, 108, 11, 20, 97];
        for limit in 0..40 {
            assert_eq!(
                encode_to(&sample, &mut &mut short_out[..limit])
                    .expect_err("encode_to write fail")
                    .kind(),
                ErrorKind::WriteZero
            );
        }

        let mut sink = Cursor::new([0u8; 64]);
        assert_eq!(
            encode_reader(&mut FailingReader, &mut sink)
                .expect_err("encode_reader read fail")
                .kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(
            encode_reader(&mut PartialReader::new(&sample, 4), &mut &mut short_out[..2])
                .expect_err("encode_reader feed write fail")
                .kind(),
            ErrorKind::WriteZero
        );
        assert_eq!(
            encode_reader(&mut PartialReader::new(&sample[..2], 2), &mut &mut short_out[..2])
                .expect_err("encode_reader finish write fail")
                .kind(),
            ErrorKind::WriteZero
        );

        let mut overflow_feed = StreamEncoder {
            buf: [0u8; 4],
            fill: 3,
            wrote_any: false,
            written: usize::MAX - 2,
        };
        assert_eq!(
            overflow_feed
                .feed(&[0u8], &mut sink)
                .expect_err("written overflow in feed")
                .kind(),
            ErrorKind::InvalidInput
        );
        let overflow_finish = StreamEncoder {
            buf: [0u8; 4],
            fill: 1,
            wrote_any: false,
            written: usize::MAX - 2,
        };
        assert_eq!(
            overflow_finish
                .finish(&mut sink)
                .expect_err("written overflow in finish")
                .kind(),
            ErrorKind::InvalidInput
        );

        // Direct overflow and `pos == 0` wraparound-bypass guard checks on
        // StreamDecoder.
        let mut dec_pos_overflow = StreamDecoder {
            pos: usize::MAX,
            ..StreamDecoder::new()
        };
        assert!(matches!(
            dec_pos_overflow.feed_with(b"a", |_| Ok::<_, DecodeIoError>(())),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));

        // Even if `started` is true while `pos == 0`, `finish_with` must still
        // validate the buffered word rather than returning `Ok(0)`.
        let started_at_zero = StreamDecoder {
            word_buf: *b"notword",
            word_len: 7,
            started: true,
            pos: 0,
            ..StreamDecoder::new()
        };
        assert_eq!(
            started_at_zero.finish_with(|_| Ok::<_, DecodeIoError>(())),
            Err(DecodeIoError::Decode(DecodeError::UnrecognizedWord { offset: 0 }))
        );

        let mut dec_out_overflow_32 = StreamDecoder {
            out_pos: usize::MAX - 2,
            ..StreamDecoder::new()
        };
        assert!(matches!(
            dec_out_overflow_32.feed_with(b"academy-academy-academy-", |_| {
                Ok::<_, DecodeIoError>(())
            }),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));
        for (tail, min_overflow_room) in [
            (&b"academy"[..], 0usize),
            (&b"academy-academy"[..], 1usize),
            (&b"academy-academy-ego"[..], 2usize),
        ] {
            let mut dec = StreamDecoder {
                out_pos: usize::MAX - min_overflow_room,
                ..StreamDecoder::new()
            };
            dec.feed_with(tail, |_| Ok::<_, DecodeIoError>(()))
                .expect("feed tail words");
            assert!(matches!(
                dec.finish_with(|_| Ok::<_, DecodeIoError>(())),
                Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
            ));
        }

        let io_dec_err =
            decode_reader(&mut FailingReader, &mut sink).expect_err("decode_reader read fail");
        assert!(
            matches!(io_dec_err, DecodeIoError::Io(ref e) if e.kind() == ErrorKind::BrokenPipe)
        );
        let as_io_err: &dyn core::error::Error = &io_dec_err;
        assert!(!format_display::<96>(as_io_err).as_str().is_empty());

        for encoded_case in [
            "digital-apollo-aroma--rival-artist-rebel".as_bytes(),
            b"academy",
            b"academy-academy",
            b"consul-quiet-fax",
        ] {
            assert!(matches!(
                decode_to(encoded_case, &mut &mut short_out[..0]),
                Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
            ));
            assert!(matches!(
                decode_reader(&mut PartialReader::new(encoded_case, 8), &mut &mut short_out[..0]),
                Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
            ));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn alloc_helpers() {
        let bytes = [101, 2, 240, 6, 108, 11, 20, 97];
        let expected = "digital-apollo-aroma--rival-artist-rebel";
        assert_eq!(encode(bytes), expected);
        assert_eq!(to_string(bytes), expected);
        assert_eq!(decode(expected).expect("valid 8-byte vector"), bytes);
        assert_eq!(encode(b""), "");
        assert_eq!(decode("").expect("empty mnemonic"), b"");

        for len in 0..=140 {
            let input: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 53 + 19) & 0xFF).expect("masked to u8"))
                .collect();
            let enc = encode(&input);
            assert_eq!(decode(&enc).expect("round-trip"), input);
        }

        assert_eq!(decode("notaword"), Err(DecodeError::UnrecognizedWord { offset: 0 }));
        assert_eq!(
            decode("Academy"),
            Err(DecodeError::InvalidByte {
                offset: 0,
                byte: b'A'
            })
        );

        // Exact-size allocation without over-allocating `max_decoded_len`.
        let four_bytes = decode("academy-academy-academy").expect("valid 4-byte mnemonic");
        assert_eq!(four_bytes, [0, 0, 0, 0]);
        assert_eq!(four_bytes.capacity(), 4);
        let empty = decode("").expect("empty mnemonic");
        assert_eq!(empty.capacity(), 0);
    }
}
