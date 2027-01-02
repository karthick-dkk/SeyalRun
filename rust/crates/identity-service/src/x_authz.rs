//! Helpers for the authorization group: app/accessrequest.py, app/approvalmail.py, the
//! za_authorizations row, pydantic datetime parsing, the inventory calls and a read-only port of
//! internal.py's `authz_host_ids` / `authz_resolve` (what access_requests needs from them).

use crate::{fapi, fapi::Res, rbac, util, S};
use axum::{
    http::{header, HeaderValue},
    response::Response,
};
use chrono::{DateTime, Datelike, Duration, NaiveDate, Timelike, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgRow, Row};
use std::collections::{BTreeSet, HashSet};

pub const USER_REQUEST: &str = "user_request";
pub const EMAIL_TOKEN_LIFETIME_DAYS: i64 = 7;
pub const DURATIONS: [(&str, i64, &str); 6] = [
    ("1h", 60, "1 hour"),
    ("8h", 480, "8 hours"),
    ("1d", 1440, "1 day"),
    ("7d", 10080, "7 days"),
    ("30d", 43200, "30 days"),
    ("30y", 15_778_080, "30 years"), // 30 x 365.25 days, rounded down
];

/// "30 years", not "15778080 minutes": what an approver is shown.
pub fn duration_label(minutes: i64) -> String {
    DURATIONS
        .iter()
        .find(|(_, m, _)| *m == minutes)
        .map(|(_, _, l)| l.to_string())
        .unwrap_or_else(|| format!("{minutes} minutes"))
}

// ------------------------------------------------------------------ unicode categories
// unicodedata 15.0.0
static CAT_ONE_LINE: &[(u32, u32)] = &[
    (0x0, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x600, 0x605), (0x61C, 0x61C), (0x6DD, 0x6DD),
    (0x70F, 0x70F), (0x890, 0x891), (0x8E2, 0x8E2), (0x180E, 0x180E), (0x200B, 0x200F),
    (0x2028, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F), (0xD800, 0xDFFF), (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB), (0x110BD, 0x110BD), (0x110CD, 0x110CD), (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0001, 0xE0001), (0xE0020, 0xE007F),
];
static CAT_REASON: &[(u32, u32)] = &[
    (0x0, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x378, 0x379), (0x380, 0x383), (0x38B, 0x38B),
    (0x38D, 0x38D), (0x3A2, 0x3A2), (0x530, 0x530), (0x557, 0x558), (0x58B, 0x58C), (0x590, 0x590),
    (0x5C8, 0x5CF), (0x5EB, 0x5EE), (0x5F5, 0x605), (0x61C, 0x61C), (0x6DD, 0x6DD), (0x70E, 0x70F),
    (0x74B, 0x74C), (0x7B2, 0x7BF), (0x7FB, 0x7FC), (0x82E, 0x82F), (0x83F, 0x83F), (0x85C, 0x85D),
    (0x85F, 0x85F), (0x86B, 0x86F), (0x88F, 0x897), (0x8E2, 0x8E2), (0x984, 0x984), (0x98D, 0x98E),
    (0x991, 0x992), (0x9A9, 0x9A9), (0x9B1, 0x9B1), (0x9B3, 0x9B5), (0x9BA, 0x9BB), (0x9C5, 0x9C6),
    (0x9C9, 0x9CA), (0x9CF, 0x9D6), (0x9D8, 0x9DB), (0x9DE, 0x9DE), (0x9E4, 0x9E5), (0x9FF, 0xA00),
    (0xA04, 0xA04), (0xA0B, 0xA0E), (0xA11, 0xA12), (0xA29, 0xA29), (0xA31, 0xA31), (0xA34, 0xA34),
    (0xA37, 0xA37), (0xA3A, 0xA3B), (0xA3D, 0xA3D), (0xA43, 0xA46), (0xA49, 0xA4A), (0xA4E, 0xA50),
    (0xA52, 0xA58), (0xA5D, 0xA5D), (0xA5F, 0xA65), (0xA77, 0xA80), (0xA84, 0xA84), (0xA8E, 0xA8E),
    (0xA92, 0xA92), (0xAA9, 0xAA9), (0xAB1, 0xAB1), (0xAB4, 0xAB4), (0xABA, 0xABB), (0xAC6, 0xAC6),
    (0xACA, 0xACA), (0xACE, 0xACF), (0xAD1, 0xADF), (0xAE4, 0xAE5), (0xAF2, 0xAF8), (0xB00, 0xB00),
    (0xB04, 0xB04), (0xB0D, 0xB0E), (0xB11, 0xB12), (0xB29, 0xB29), (0xB31, 0xB31), (0xB34, 0xB34),
    (0xB3A, 0xB3B), (0xB45, 0xB46), (0xB49, 0xB4A), (0xB4E, 0xB54), (0xB58, 0xB5B), (0xB5E, 0xB5E),
    (0xB64, 0xB65), (0xB78, 0xB81), (0xB84, 0xB84), (0xB8B, 0xB8D), (0xB91, 0xB91), (0xB96, 0xB98),
    (0xB9B, 0xB9B), (0xB9D, 0xB9D), (0xBA0, 0xBA2), (0xBA5, 0xBA7), (0xBAB, 0xBAD), (0xBBA, 0xBBD),
    (0xBC3, 0xBC5), (0xBC9, 0xBC9), (0xBCE, 0xBCF), (0xBD1, 0xBD6), (0xBD8, 0xBE5), (0xBFB, 0xBFF),
    (0xC0D, 0xC0D), (0xC11, 0xC11), (0xC29, 0xC29), (0xC3A, 0xC3B), (0xC45, 0xC45), (0xC49, 0xC49),
    (0xC4E, 0xC54), (0xC57, 0xC57), (0xC5B, 0xC5C), (0xC5E, 0xC5F), (0xC64, 0xC65), (0xC70, 0xC76),
    (0xC8D, 0xC8D), (0xC91, 0xC91), (0xCA9, 0xCA9), (0xCB4, 0xCB4), (0xCBA, 0xCBB), (0xCC5, 0xCC5),
    (0xCC9, 0xCC9), (0xCCE, 0xCD4), (0xCD7, 0xCDC), (0xCDF, 0xCDF), (0xCE4, 0xCE5), (0xCF0, 0xCF0),
    (0xCF4, 0xCFF), (0xD0D, 0xD0D), (0xD11, 0xD11), (0xD45, 0xD45), (0xD49, 0xD49), (0xD50, 0xD53),
    (0xD64, 0xD65), (0xD80, 0xD80), (0xD84, 0xD84), (0xD97, 0xD99), (0xDB2, 0xDB2), (0xDBC, 0xDBC),
    (0xDBE, 0xDBF), (0xDC7, 0xDC9), (0xDCB, 0xDCE), (0xDD5, 0xDD5), (0xDD7, 0xDD7), (0xDE0, 0xDE5),
    (0xDF0, 0xDF1), (0xDF5, 0xE00), (0xE3B, 0xE3E), (0xE5C, 0xE80), (0xE83, 0xE83), (0xE85, 0xE85),
    (0xE8B, 0xE8B), (0xEA4, 0xEA4), (0xEA6, 0xEA6), (0xEBE, 0xEBF), (0xEC5, 0xEC5), (0xEC7, 0xEC7),
    (0xECF, 0xECF), (0xEDA, 0xEDB), (0xEE0, 0xEFF), (0xF48, 0xF48), (0xF6D, 0xF70), (0xF98, 0xF98),
    (0xFBD, 0xFBD), (0xFCD, 0xFCD), (0xFDB, 0xFFF), (0x10C6, 0x10C6), (0x10C8, 0x10CC),
    (0x10CE, 0x10CF), (0x1249, 0x1249), (0x124E, 0x124F), (0x1257, 0x1257), (0x1259, 0x1259),
    (0x125E, 0x125F), (0x1289, 0x1289), (0x128E, 0x128F), (0x12B1, 0x12B1), (0x12B6, 0x12B7),
    (0x12BF, 0x12BF), (0x12C1, 0x12C1), (0x12C6, 0x12C7), (0x12D7, 0x12D7), (0x1311, 0x1311),
    (0x1316, 0x1317), (0x135B, 0x135C), (0x137D, 0x137F), (0x139A, 0x139F), (0x13F6, 0x13F7),
    (0x13FE, 0x13FF), (0x169D, 0x169F), (0x16F9, 0x16FF), (0x1716, 0x171E), (0x1737, 0x173F),
    (0x1754, 0x175F), (0x176D, 0x176D), (0x1771, 0x1771), (0x1774, 0x177F), (0x17DE, 0x17DF),
    (0x17EA, 0x17EF), (0x17FA, 0x17FF), (0x180E, 0x180E), (0x181A, 0x181F), (0x1879, 0x187F),
    (0x18AB, 0x18AF), (0x18F6, 0x18FF), (0x191F, 0x191F), (0x192C, 0x192F), (0x193C, 0x193F),
    (0x1941, 0x1943), (0x196E, 0x196F), (0x1975, 0x197F), (0x19AC, 0x19AF), (0x19CA, 0x19CF),
    (0x19DB, 0x19DD), (0x1A1C, 0x1A1D), (0x1A5F, 0x1A5F), (0x1A7D, 0x1A7E), (0x1A8A, 0x1A8F),
    (0x1A9A, 0x1A9F), (0x1AAE, 0x1AAF), (0x1ACF, 0x1AFF), (0x1B4D, 0x1B4F), (0x1B7F, 0x1B7F),
    (0x1BF4, 0x1BFB), (0x1C38, 0x1C3A), (0x1C4A, 0x1C4C), (0x1C89, 0x1C8F), (0x1CBB, 0x1CBC),
    (0x1CC8, 0x1CCF), (0x1CFB, 0x1CFF), (0x1F16, 0x1F17), (0x1F1E, 0x1F1F), (0x1F46, 0x1F47),
    (0x1F4E, 0x1F4F), (0x1F58, 0x1F58), (0x1F5A, 0x1F5A), (0x1F5C, 0x1F5C), (0x1F5E, 0x1F5E),
    (0x1F7E, 0x1F7F), (0x1FB5, 0x1FB5), (0x1FC5, 0x1FC5), (0x1FD4, 0x1FD5), (0x1FDC, 0x1FDC),
    (0x1FF0, 0x1FF1), (0x1FF5, 0x1FF5), (0x1FFF, 0x1FFF), (0x200B, 0x200F), (0x2028, 0x202E),
    (0x2060, 0x206F), (0x2072, 0x2073), (0x208F, 0x208F), (0x209D, 0x209F), (0x20C1, 0x20CF),
    (0x20F1, 0x20FF), (0x218C, 0x218F), (0x2427, 0x243F), (0x244B, 0x245F), (0x2B74, 0x2B75),
    (0x2B96, 0x2B96), (0x2CF4, 0x2CF8), (0x2D26, 0x2D26), (0x2D28, 0x2D2C), (0x2D2E, 0x2D2F),
    (0x2D68, 0x2D6E), (0x2D71, 0x2D7E), (0x2D97, 0x2D9F), (0x2DA7, 0x2DA7), (0x2DAF, 0x2DAF),
    (0x2DB7, 0x2DB7), (0x2DBF, 0x2DBF), (0x2DC7, 0x2DC7), (0x2DCF, 0x2DCF), (0x2DD7, 0x2DD7),
    (0x2DDF, 0x2DDF), (0x2E5E, 0x2E7F), (0x2E9A, 0x2E9A), (0x2EF4, 0x2EFF), (0x2FD6, 0x2FEF),
    (0x2FFC, 0x2FFF), (0x3040, 0x3040), (0x3097, 0x3098), (0x3100, 0x3104), (0x3130, 0x3130),
    (0x318F, 0x318F), (0x31E4, 0x31EF), (0x321F, 0x321F), (0xA48D, 0xA48F), (0xA4C7, 0xA4CF),
    (0xA62C, 0xA63F), (0xA6F8, 0xA6FF), (0xA7CB, 0xA7CF), (0xA7D2, 0xA7D2), (0xA7D4, 0xA7D4),
    (0xA7DA, 0xA7F1), (0xA82D, 0xA82F), (0xA83A, 0xA83F), (0xA878, 0xA87F), (0xA8C6, 0xA8CD),
    (0xA8DA, 0xA8DF), (0xA954, 0xA95E), (0xA97D, 0xA97F), (0xA9CE, 0xA9CE), (0xA9DA, 0xA9DD),
    (0xA9FF, 0xA9FF), (0xAA37, 0xAA3F), (0xAA4E, 0xAA4F), (0xAA5A, 0xAA5B), (0xAAC3, 0xAADA),
    (0xAAF7, 0xAB00), (0xAB07, 0xAB08), (0xAB0F, 0xAB10), (0xAB17, 0xAB1F), (0xAB27, 0xAB27),
    (0xAB2F, 0xAB2F), (0xAB6C, 0xAB6F), (0xABEE, 0xABEF), (0xABFA, 0xABFF), (0xD7A4, 0xD7AF),
    (0xD7C7, 0xD7CA), (0xD7FC, 0xF8FF), (0xFA6E, 0xFA6F), (0xFADA, 0xFAFF), (0xFB07, 0xFB12),
    (0xFB18, 0xFB1C), (0xFB37, 0xFB37), (0xFB3D, 0xFB3D), (0xFB3F, 0xFB3F), (0xFB42, 0xFB42),
    (0xFB45, 0xFB45), (0xFBC3, 0xFBD2), (0xFD90, 0xFD91), (0xFDC8, 0xFDCE), (0xFDD0, 0xFDEF),
    (0xFE1A, 0xFE1F), (0xFE53, 0xFE53), (0xFE67, 0xFE67), (0xFE6C, 0xFE6F), (0xFE75, 0xFE75),
    (0xFEFD, 0xFF00), (0xFFBF, 0xFFC1), (0xFFC8, 0xFFC9), (0xFFD0, 0xFFD1), (0xFFD8, 0xFFD9),
    (0xFFDD, 0xFFDF), (0xFFE7, 0xFFE7), (0xFFEF, 0xFFFB), (0xFFFE, 0xFFFF), (0x1000C, 0x1000C),
    (0x10027, 0x10027), (0x1003B, 0x1003B), (0x1003E, 0x1003E), (0x1004E, 0x1004F),
    (0x1005E, 0x1007F), (0x100FB, 0x100FF), (0x10103, 0x10106), (0x10134, 0x10136),
    (0x1018F, 0x1018F), (0x1019D, 0x1019F), (0x101A1, 0x101CF), (0x101FE, 0x1027F),
    (0x1029D, 0x1029F), (0x102D1, 0x102DF), (0x102FC, 0x102FF), (0x10324, 0x1032C),
    (0x1034B, 0x1034F), (0x1037B, 0x1037F), (0x1039E, 0x1039E), (0x103C4, 0x103C7),
    (0x103D6, 0x103FF), (0x1049E, 0x1049F), (0x104AA, 0x104AF), (0x104D4, 0x104D7),
    (0x104FC, 0x104FF), (0x10528, 0x1052F), (0x10564, 0x1056E), (0x1057B, 0x1057B),
    (0x1058B, 0x1058B), (0x10593, 0x10593), (0x10596, 0x10596), (0x105A2, 0x105A2),
    (0x105B2, 0x105B2), (0x105BA, 0x105BA), (0x105BD, 0x105FF), (0x10737, 0x1073F),
    (0x10756, 0x1075F), (0x10768, 0x1077F), (0x10786, 0x10786), (0x107B1, 0x107B1),
    (0x107BB, 0x107FF), (0x10806, 0x10807), (0x10809, 0x10809), (0x10836, 0x10836),
    (0x10839, 0x1083B), (0x1083D, 0x1083E), (0x10856, 0x10856), (0x1089F, 0x108A6),
    (0x108B0, 0x108DF), (0x108F3, 0x108F3), (0x108F6, 0x108FA), (0x1091C, 0x1091E),
    (0x1093A, 0x1093E), (0x10940, 0x1097F), (0x109B8, 0x109BB), (0x109D0, 0x109D1),
    (0x10A04, 0x10A04), (0x10A07, 0x10A0B), (0x10A14, 0x10A14), (0x10A18, 0x10A18),
    (0x10A36, 0x10A37), (0x10A3B, 0x10A3E), (0x10A49, 0x10A4F), (0x10A59, 0x10A5F),
    (0x10AA0, 0x10ABF), (0x10AE7, 0x10AEA), (0x10AF7, 0x10AFF), (0x10B36, 0x10B38),
    (0x10B56, 0x10B57), (0x10B73, 0x10B77), (0x10B92, 0x10B98), (0x10B9D, 0x10BA8),
    (0x10BB0, 0x10BFF), (0x10C49, 0x10C7F), (0x10CB3, 0x10CBF), (0x10CF3, 0x10CF9),
    (0x10D28, 0x10D2F), (0x10D3A, 0x10E5F), (0x10E7F, 0x10E7F), (0x10EAA, 0x10EAA),
    (0x10EAE, 0x10EAF), (0x10EB2, 0x10EFC), (0x10F28, 0x10F2F), (0x10F5A, 0x10F6F),
    (0x10F8A, 0x10FAF), (0x10FCC, 0x10FDF), (0x10FF7, 0x10FFF), (0x1104E, 0x11051),
    (0x11076, 0x1107E), (0x110BD, 0x110BD), (0x110C3, 0x110CF), (0x110E9, 0x110EF),
    (0x110FA, 0x110FF), (0x11135, 0x11135), (0x11148, 0x1114F), (0x11177, 0x1117F),
    (0x111E0, 0x111E0), (0x111F5, 0x111FF), (0x11212, 0x11212), (0x11242, 0x1127F),
    (0x11287, 0x11287), (0x11289, 0x11289), (0x1128E, 0x1128E), (0x1129E, 0x1129E),
    (0x112AA, 0x112AF), (0x112EB, 0x112EF), (0x112FA, 0x112FF), (0x11304, 0x11304),
    (0x1130D, 0x1130E), (0x11311, 0x11312), (0x11329, 0x11329), (0x11331, 0x11331),
    (0x11334, 0x11334), (0x1133A, 0x1133A), (0x11345, 0x11346), (0x11349, 0x1134A),
    (0x1134E, 0x1134F), (0x11351, 0x11356), (0x11358, 0x1135C), (0x11364, 0x11365),
    (0x1136D, 0x1136F), (0x11375, 0x113FF), (0x1145C, 0x1145C), (0x11462, 0x1147F),
    (0x114C8, 0x114CF), (0x114DA, 0x1157F), (0x115B6, 0x115B7), (0x115DE, 0x115FF),
    (0x11645, 0x1164F), (0x1165A, 0x1165F), (0x1166D, 0x1167F), (0x116BA, 0x116BF),
    (0x116CA, 0x116FF), (0x1171B, 0x1171C), (0x1172C, 0x1172F), (0x11747, 0x117FF),
    (0x1183C, 0x1189F), (0x118F3, 0x118FE), (0x11907, 0x11908), (0x1190A, 0x1190B),
    (0x11914, 0x11914), (0x11917, 0x11917), (0x11936, 0x11936), (0x11939, 0x1193A),
    (0x11947, 0x1194F), (0x1195A, 0x1199F), (0x119A8, 0x119A9), (0x119D8, 0x119D9),
    (0x119E5, 0x119FF), (0x11A48, 0x11A4F), (0x11AA3, 0x11AAF), (0x11AF9, 0x11AFF),
    (0x11B0A, 0x11BFF), (0x11C09, 0x11C09), (0x11C37, 0x11C37), (0x11C46, 0x11C4F),
    (0x11C6D, 0x11C6F), (0x11C90, 0x11C91), (0x11CA8, 0x11CA8), (0x11CB7, 0x11CFF),
    (0x11D07, 0x11D07), (0x11D0A, 0x11D0A), (0x11D37, 0x11D39), (0x11D3B, 0x11D3B),
    (0x11D3E, 0x11D3E), (0x11D48, 0x11D4F), (0x11D5A, 0x11D5F), (0x11D66, 0x11D66),
    (0x11D69, 0x11D69), (0x11D8F, 0x11D8F), (0x11D92, 0x11D92), (0x11D99, 0x11D9F),
    (0x11DAA, 0x11EDF), (0x11EF9, 0x11EFF), (0x11F11, 0x11F11), (0x11F3B, 0x11F3D),
    (0x11F5A, 0x11FAF), (0x11FB1, 0x11FBF), (0x11FF2, 0x11FFE), (0x1239A, 0x123FF),
    (0x1246F, 0x1246F), (0x12475, 0x1247F), (0x12544, 0x12F8F), (0x12FF3, 0x12FFF),
    (0x13430, 0x1343F), (0x13456, 0x143FF), (0x14647, 0x167FF), (0x16A39, 0x16A3F),
    (0x16A5F, 0x16A5F), (0x16A6A, 0x16A6D), (0x16ABF, 0x16ABF), (0x16ACA, 0x16ACF),
    (0x16AEE, 0x16AEF), (0x16AF6, 0x16AFF), (0x16B46, 0x16B4F), (0x16B5A, 0x16B5A),
    (0x16B62, 0x16B62), (0x16B78, 0x16B7C), (0x16B90, 0x16E3F), (0x16E9B, 0x16EFF),
    (0x16F4B, 0x16F4E), (0x16F88, 0x16F8E), (0x16FA0, 0x16FDF), (0x16FE5, 0x16FEF),
    (0x16FF2, 0x16FFF), (0x187F8, 0x187FF), (0x18CD6, 0x18CFF), (0x18D09, 0x1AFEF),
    (0x1AFF4, 0x1AFF4), (0x1AFFC, 0x1AFFC), (0x1AFFF, 0x1AFFF), (0x1B123, 0x1B131),
    (0x1B133, 0x1B14F), (0x1B153, 0x1B154), (0x1B156, 0x1B163), (0x1B168, 0x1B16F),
    (0x1B2FC, 0x1BBFF), (0x1BC6B, 0x1BC6F), (0x1BC7D, 0x1BC7F), (0x1BC89, 0x1BC8F),
    (0x1BC9A, 0x1BC9B), (0x1BCA0, 0x1CEFF), (0x1CF2E, 0x1CF2F), (0x1CF47, 0x1CF4F),
    (0x1CFC4, 0x1CFFF), (0x1D0F6, 0x1D0FF), (0x1D127, 0x1D128), (0x1D173, 0x1D17A),
    (0x1D1EB, 0x1D1FF), (0x1D246, 0x1D2BF), (0x1D2D4, 0x1D2DF), (0x1D2F4, 0x1D2FF),
    (0x1D357, 0x1D35F), (0x1D379, 0x1D3FF), (0x1D455, 0x1D455), (0x1D49D, 0x1D49D),
    (0x1D4A0, 0x1D4A1), (0x1D4A3, 0x1D4A4), (0x1D4A7, 0x1D4A8), (0x1D4AD, 0x1D4AD),
    (0x1D4BA, 0x1D4BA), (0x1D4BC, 0x1D4BC), (0x1D4C4, 0x1D4C4), (0x1D506, 0x1D506),
    (0x1D50B, 0x1D50C), (0x1D515, 0x1D515), (0x1D51D, 0x1D51D), (0x1D53A, 0x1D53A),
    (0x1D53F, 0x1D53F), (0x1D545, 0x1D545), (0x1D547, 0x1D549), (0x1D551, 0x1D551),
    (0x1D6A6, 0x1D6A7), (0x1D7CC, 0x1D7CD), (0x1DA8C, 0x1DA9A), (0x1DAA0, 0x1DAA0),
    (0x1DAB0, 0x1DEFF), (0x1DF1F, 0x1DF24), (0x1DF2B, 0x1DFFF), (0x1E007, 0x1E007),
    (0x1E019, 0x1E01A), (0x1E022, 0x1E022), (0x1E025, 0x1E025), (0x1E02B, 0x1E02F),
    (0x1E06E, 0x1E08E), (0x1E090, 0x1E0FF), (0x1E12D, 0x1E12F), (0x1E13E, 0x1E13F),
    (0x1E14A, 0x1E14D), (0x1E150, 0x1E28F), (0x1E2AF, 0x1E2BF), (0x1E2FA, 0x1E2FE),
    (0x1E300, 0x1E4CF), (0x1E4FA, 0x1E7DF), (0x1E7E7, 0x1E7E7), (0x1E7EC, 0x1E7EC),
    (0x1E7EF, 0x1E7EF), (0x1E7FF, 0x1E7FF), (0x1E8C5, 0x1E8C6), (0x1E8D7, 0x1E8FF),
    (0x1E94C, 0x1E94F), (0x1E95A, 0x1E95D), (0x1E960, 0x1EC70), (0x1ECB5, 0x1ED00),
    (0x1ED3E, 0x1EDFF), (0x1EE04, 0x1EE04), (0x1EE20, 0x1EE20), (0x1EE23, 0x1EE23),
    (0x1EE25, 0x1EE26), (0x1EE28, 0x1EE28), (0x1EE33, 0x1EE33), (0x1EE38, 0x1EE38),
    (0x1EE3A, 0x1EE3A), (0x1EE3C, 0x1EE41), (0x1EE43, 0x1EE46), (0x1EE48, 0x1EE48),
    (0x1EE4A, 0x1EE4A), (0x1EE4C, 0x1EE4C), (0x1EE50, 0x1EE50), (0x1EE53, 0x1EE53),
    (0x1EE55, 0x1EE56), (0x1EE58, 0x1EE58), (0x1EE5A, 0x1EE5A), (0x1EE5C, 0x1EE5C),
    (0x1EE5E, 0x1EE5E), (0x1EE60, 0x1EE60), (0x1EE63, 0x1EE63), (0x1EE65, 0x1EE66),
    (0x1EE6B, 0x1EE6B), (0x1EE73, 0x1EE73), (0x1EE78, 0x1EE78), (0x1EE7D, 0x1EE7D),
    (0x1EE7F, 0x1EE7F), (0x1EE8A, 0x1EE8A), (0x1EE9C, 0x1EEA0), (0x1EEA4, 0x1EEA4),
    (0x1EEAA, 0x1EEAA), (0x1EEBC, 0x1EEEF), (0x1EEF2, 0x1EFFF), (0x1F02C, 0x1F02F),
    (0x1F094, 0x1F09F), (0x1F0AF, 0x1F0B0), (0x1F0C0, 0x1F0C0), (0x1F0D0, 0x1F0D0),
    (0x1F0F6, 0x1F0FF), (0x1F1AE, 0x1F1E5), (0x1F203, 0x1F20F), (0x1F23C, 0x1F23F),
    (0x1F249, 0x1F24F), (0x1F252, 0x1F25F), (0x1F266, 0x1F2FF), (0x1F6D8, 0x1F6DB),
    (0x1F6ED, 0x1F6EF), (0x1F6FD, 0x1F6FF), (0x1F777, 0x1F77A), (0x1F7DA, 0x1F7DF),
    (0x1F7EC, 0x1F7EF), (0x1F7F1, 0x1F7FF), (0x1F80C, 0x1F80F), (0x1F848, 0x1F84F),
    (0x1F85A, 0x1F85F), (0x1F888, 0x1F88F), (0x1F8AE, 0x1F8AF), (0x1F8B2, 0x1F8FF),
    (0x1FA54, 0x1FA5F), (0x1FA6E, 0x1FA6F), (0x1FA7D, 0x1FA7F), (0x1FA89, 0x1FA8F),
    (0x1FABE, 0x1FABE), (0x1FAC6, 0x1FACD), (0x1FADC, 0x1FADF), (0x1FAE9, 0x1FAEF),
    (0x1FAF9, 0x1FAFF), (0x1FB93, 0x1FB93), (0x1FBCB, 0x1FBEF), (0x1FBFA, 0x1FFFF),
    (0x2A6E0, 0x2A6FF), (0x2B73A, 0x2B73F), (0x2B81E, 0x2B81F), (0x2CEA2, 0x2CEAF),
    (0x2EBE1, 0x2F7FF), (0x2FA1E, 0x2FFFF), (0x3134B, 0x3134F), (0x323B0, 0xE00FF),
    (0xE01F0, 0x10FFFF),
];

fn in_ranges(c: char, t: &[(u32, u32)]) -> bool {
    let n = c as u32;
    t.binary_search_by(|&(a, b)| {
        if n < a {
            std::cmp::Ordering::Greater
        } else if n > b {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

// ------------------------------------------------------------------ html

/// `html.escape(s, quote=True)`.
pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            c => o.push(c),
        }
    }
    o
}

pub fn html_response(body: String) -> Response {
    let mut r = Response::new(axum::body::Body::from(body));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

/// `_html_page(title, message)`.
pub fn html_page(title: &str, message: &str) -> Response {
    let title = html_escape(title);
    let message = html_escape(message);
    html_response(format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>\
<style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:480px;\
margin:96px auto;padding:0 24px;color:#1a1a1a}}\
h1{{font-size:20px;margin-bottom:8px}}p{{color:#555;line-height:1.5}}</style>\
</head><body><h1>{title}</h1><p>{message}</p></body></html>"
    ))
}

pub fn confirm_page(verb: &str, name: &str, token: &str) -> Response {
    let escaped_name = html_escape(name);
    let escaped_token = html_escape(token);
    html_response(format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{verb} request</title>\
<style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:480px;\
margin:96px auto;padding:0 24px;color:#1a1a1a}}\
h1{{font-size:20px;margin-bottom:8px}}p{{color:#555;line-height:1.5}}\
button{{margin-top:16px;padding:10px 20px;font-size:14px;border-radius:6px;border:0;\
background:#2563eb;color:#fff;cursor:pointer}}</style>\
</head><body><h1>{verb} this request?</h1>\
<p>'{escaped_name}' is waiting on your review. Click below to confirm — this \
page performs no action until you do.</p>\
<form method='post' action='email-action?token={escaped_token}'>\
<button type='submit'>{verb}</button></form></body></html>"
    ))
}

// ------------------------------------------------------------------ accessrequest.py

/// `clean_reason`: Err carries the ValueError text.
pub fn clean_reason(value: &str) -> Result<String, String> {
    let v = value.replace("\r\n", "\n").replace('\r', "\n").replace('\t', " ");
    for ch in v.chars() {
        if ch != '\n' && in_ranges(ch, CAT_REASON) {
            return Err(format!(
                "reason contains a control or invisible character (U+{:04X})",
                ch as u32
            ));
        }
    }
    let stripped = crate::pyval::py_strip(&v);
    let lines: Vec<&str> = stripped.split('\n').map(py_rstrip).collect();
    if lines.len() > 20 {
        return Err("reason may have at most 20 lines".into());
    }
    let joined = lines.join("\n");
    let v = crate::pyval::py_strip(&joined).to_string();
    let n = v.chars().count();
    if !(3..=1000).contains(&n) {
        return Err("reason must be 3-1000 characters".into());
    }
    Ok(v)
}

fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(crate::pyval::is_py_space)
}

// ------------------------------------------------------------------ approvalmail.py

pub fn one_line(text: &str, limit: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if in_ranges(c, CAT_ONE_LINE) { ' ' } else { c })
        .collect();
    let s = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= limit {
        s
    } else {
        let mut t: String = s.chars().take(limit.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// Python `str.splitlines()`.
fn splitlines(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut it = s.chars().peekable();
    let mut any = false;
    while let Some(c) = it.next() {
        any = true;
        match c {
            '\r' => {
                if it.peek() == Some(&'\n') {
                    it.next();
                }
                out.push(std::mem::take(&mut cur));
                any = false;
            }
            '\n' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => {
                out.push(std::mem::take(&mut cur));
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any {
        out.push(cur);
    }
    out
}

pub fn quote_untrusted(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = splitlines(text).iter().map(|l| one_line(l, 1000)).collect();
    if lines.is_empty() {
        lines.push(String::new());
    }
    if lines.len() > 20 {
        lines.truncate(20);
        lines.push("[…truncated]".into());
    }
    lines
        .into_iter()
        .map(|l| if l.is_empty() { ">".to_string() } else { format!("> {l}") })
        .collect()
}

/// `build_approval_email`: (subject, body).
pub fn build_approval_email(
    a: &Authz,
    approve: Option<&str>,
    reject: Option<&str>,
    requester_name: &str,
    lifetime_days: i64,
) -> (String, String) {
    let hosts = one_line(&a.host_ids.join(", "), 300);
    let actions = one_line(&a.actions.join(", "), 300);
    let mut lines: Vec<String> = vec![
        "A new access authorization is pending your approval:".into(),
        String::new(),
        format!("  Name: {}", one_line(&a.name, 300)),
        format!("  Hosts: {}", if hosts.is_empty() { "(none)" } else { &hosts }),
        format!("  Actions: {}", if actions.is_empty() { "(none)" } else { &actions }),
    ];
    let is_request = a.request_kind.as_deref() == Some(USER_REQUEST);
    if is_request {
        lines.push(format!(
            "  Duration if approved: {} from approval",
            duration_label(a.request_duration_minutes.unwrap_or(0) as i64)
        ));
    } else {
        lines.push(format!(
            "  Expires if approved: {}",
            a.date_expired
                .map(util::isoformat)
                .unwrap_or_else(|| "n/a".into())
        ));
    }
    lines.push(String::new());
    match (approve, reject) {
        (Some(ap), Some(re)) if !ap.is_empty() && !re.is_empty() => {
            lines.push(format!("Approve: {ap}"));
            lines.push(format!("Reject: {re}"));
            lines.push(String::new());
        }
        _ => {
            lines.push(
                "Set 'App Public URL' in Platform Settings to enable one-click approval \
links by email. In the meantime, review this request in the SeyalRun \
console under Authorizations."
                    .into(),
            );
            lines.push(String::new());
        }
    }
    lines.push(format!(
        "This link expires in {lifetime_days} days and can only be used once."
    ));
    if is_request {
        lines.push(String::new());
        let who = one_line(requester_name, 100);
        lines.push(format!(
            "Reason given by {} (not verified):",
            if who.is_empty() { "the requester" } else { &who }
        ));
        lines.extend(quote_untrusted(a.reason.as_deref().unwrap_or("")));
    }
    (
        format!("Approval needed: {}", one_line(&a.name, 150)),
        lines.join("\n"),
    )
}

// ------------------------------------------------------------------ pydantic datetime

/// pydantic v2 `datetime | None` from a JSON value (lax mode). Naive values are taken as UTC.
pub fn parse_datetime(v: &Value, loc: Vec<Value>) -> Result<Option<DateTime<Utc>>, fapi::VErr> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let f = if let Some(i) = n.as_i64() {
                (i as f64, Some(i))
            } else {
                (n.as_f64().unwrap_or(f64::NAN), None)
            };
            from_timestamp(f.0, f.1, &loc, v).map(Some)
        }
        Value::String(s) => parse_dt_str(s, &loc).map(Some),
        _ => Err(fapi::VErr::new(
            "datetime_type",
            loc,
            "Input should be a valid datetime",
            v.clone(),
        )),
    }
}

fn dt_err(loc: &[Value], input: &str, e: &str) -> fapi::VErr {
    fapi::VErr::new(
        "datetime_from_date_parsing",
        loc.to_vec(),
        format!("Input should be a valid datetime or date, {e}"),
        json!(input),
    )
    .with_ctx(json!({ "error": e }))
}

fn from_timestamp(
    f: f64,
    int: Option<i64>,
    loc: &[Value],
    input: &Value,
) -> Result<DateTime<Utc>, fapi::VErr> {
    let bad = |m: &str| {
        fapi::VErr::new(
            "datetime_parsing",
            loc.to_vec(),
            format!("Input should be a valid datetime, {m}"),
            input.clone(),
        )
        .with_ctx(json!({ "error": m }))
    };
    if f.is_nan() {
        return Err(bad("NaN values not permitted"));
    }
    let (secs, micros): (i64, i64) = if f.abs() > 20_000_000_000.0 {
        // milliseconds
        let ms_total = match int {
            Some(i) => i as i128,
            None => f.round() as i128,
        };
        let s = ms_total.div_euclid(1000);
        let ms = ms_total.rem_euclid(1000);
        if s > 253_402_300_799 {
            return Err(bad("dates after 9999 are not supported as unix timestamps"));
        }
        if s < -62_167_219_200 {
            return Err(bad("dates before 0000 are not supported as unix timestamps"));
        }
        (s as i64, (ms * 1000) as i64)
    } else {
        let s = f.floor();
        if s > 253_402_300_799.0 {
            return Err(bad("dates after 9999 are not supported as unix timestamps"));
        }
        if s < -62_167_219_200.0 {
            return Err(bad("dates before 0000 are not supported as unix timestamps"));
        }
        let mut us = ((f - s) * 1_000_000.0).round() as i64;
        let mut sec = s as i64;
        if us >= 1_000_000 {
            sec += 1;
            us -= 1_000_000;
        }
        (sec, us)
    };
    DateTime::from_timestamp(secs, (micros * 1000) as u32)
        .ok_or_else(|| bad("dates after 9999 are not supported as unix timestamps"))
}

fn digits(b: &[u8]) -> Option<u32> {
    if b.iter().all(u8::is_ascii_digit) {
        std::str::from_utf8(b).ok()?.parse().ok()
    } else {
        None
    }
}

fn parse_dt_str(s: &str, loc: &[Value]) -> Result<DateTime<Utc>, fapi::VErr> {
    let b = s.as_bytes();
    // all-digit strings (optionally signed / with a fraction) are unix timestamps
    {
        let t = s.strip_prefix(['+', '-']).unwrap_or(s);
        let (whole, frac) = match t.split_once('.') {
            Some((w, f)) => (w, Some(f)),
            None => (t, None),
        };
        if !whole.is_empty()
            && whole.bytes().all(|c| c.is_ascii_digit())
            && frac.map(|f| f.bytes().all(|c| c.is_ascii_digit())).unwrap_or(true)
        {
            if let Ok(f) = s.parse::<f64>() {
                let int = if frac.is_none() { s.parse::<i64>().ok() } else { None };
                return from_timestamp(f, int, loc, &json!(s));
            }
        }
    }
    if b.len() < 10 {
        return Err(dt_err(loc, s, "input is too short"));
    }
    let y = digits(&b[0..4]).ok_or_else(|| dt_err(loc, s, "invalid character in year"))?;
    if b[4] != b'-' {
        return Err(dt_err(loc, s, "invalid date separator, expected `-`"));
    }
    let m = digits(&b[5..7]).ok_or_else(|| dt_err(loc, s, "invalid character in month"))?;
    if b[7] != b'-' {
        return Err(dt_err(loc, s, "invalid date separator, expected `-`"));
    }
    let d = digits(&b[8..10]).ok_or_else(|| dt_err(loc, s, "invalid character in day"))?;
    if !(1..=12).contains(&m) {
        return Err(dt_err(loc, s, "month value is outside expected range of 1-12"));
    }
    let date = NaiveDate::from_ymd_opt(y as i32, m, d)
        .ok_or_else(|| dt_err(loc, s, "day value is outside expected range"))?;
    let extra = || dt_err(loc, s, "unexpected extra characters at the end of the input");
    let rest = &b[10..];
    let mut offset_secs: i64 = 0;
    let (mut hh, mut mm, mut ss, mut us) = (0u32, 0u32, 0u32, 0u32);
    if !rest.is_empty() {
        if !matches!(rest[0], b'T' | b't' | b' ' | b'_') {
            return Err(extra());
        }
        let t = &rest[1..];
        if t.len() < 5 {
            return Err(extra());
        }
        hh = digits(&t[0..2]).ok_or_else(extra)?;
        if t[2] != b':' {
            return Err(extra());
        }
        mm = digits(&t[3..5]).ok_or_else(extra)?;
        if hh > 23 || mm > 59 {
            return Err(extra());
        }
        let mut i = 5;
        if t.get(i) == Some(&b':') {
            if t.len() < i + 3 {
                return Err(extra());
            }
            ss = digits(&t[i + 1..i + 3]).ok_or_else(extra)?;
            if ss > 59 {
                return Err(extra());
            }
            i += 3;
            if matches!(t.get(i), Some(b'.') | Some(b',')) {
                let st = i + 1;
                let mut j = st;
                while j < t.len() && t[j].is_ascii_digit() {
                    j += 1;
                }
                if j == st {
                    return Err(extra());
                }
                let mut frac: String = String::from_utf8_lossy(&t[st..j]).into_owned();
                frac.truncate(6);
                while frac.len() < 6 {
                    frac.push('0');
                }
                us = frac.parse().unwrap_or(0);
                i = j;
            }
        }
        let tz = &t[i..];
        if !tz.is_empty() {
            match tz[0] {
                b'Z' | b'z' if tz.len() == 1 => {}
                b'+' | b'-' => {
                    let (oh, om) = match tz.len() {
                        5 => (digits(&tz[1..3]), digits(&tz[3..5])),
                        6 if tz[3] == b':' => (digits(&tz[1..3]), digits(&tz[4..6])),
                        _ => return Err(extra()),
                    };
                    let (oh, om) = (oh.ok_or_else(extra)?, om.ok_or_else(extra)?);
                    if oh > 23 || om > 59 {
                        return Err(extra());
                    }
                    let total = (oh * 3600 + om * 60) as i64;
                    offset_secs = if tz[0] == b'-' { -total } else { total };
                }
                _ => return Err(extra()),
            }
        }
    }
    let naive = date
        .and_hms_micro_opt(hh, mm, ss, us)
        .ok_or_else(|| dt_err(loc, s, "unexpected extra characters at the end of the input"))?;
    let utc = naive.and_utc() - Duration::seconds(offset_secs);
    let _ = (utc.year(), utc.hour());
    Ok(utc)
}

// ------------------------------------------------------------------ the za_authorizations row

#[derive(Clone, Debug, Default)]
pub struct Authz {
    pub id: String,
    pub name: String,
    pub user_id: Option<String>,
    pub user_group_id: Option<String>,
    pub host_id: Option<String>,
    pub host_group_id: Option<String>,
    pub user_ids: Vec<String>,
    pub user_group_ids: Vec<String>,
    pub host_ids: Vec<String>,
    pub host_group_ids: Vec<String>,
    pub host_tag_selectors: Vec<String>,
    pub credential_id: Option<String>,
    pub credential_ids: Vec<String>,
    pub actions: Vec<String>,
    pub date_start: Option<DateTime<Utc>>,
    pub date_expired: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_at: Option<DateTime<Utc>>,
    pub status: String,
    pub requested_by: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub request_kind: Option<String>,
    pub reason: Option<String>,
    pub request_duration_minutes: Option<i32>,
}

pub const AUTHZ_COLS: &str = "id, name, user_id, user_group_id, host_id, host_group_id, user_ids, \
user_group_ids, host_ids, host_group_ids, host_tag_selectors, credential_id, credential_ids, actions, \
date_start, date_expired, enabled, created_at, status, requested_by, approved_by, approved_at, \
request_kind, reason, request_duration_minutes";

impl Authz {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        let arr = |c: &str| -> Result<Vec<String>, sqlx::Error> {
            let v: Option<Value> = r.try_get(c)?;
            Ok(util::str_list(&v))
        };
        Ok(Authz {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            user_id: r.try_get("user_id")?,
            user_group_id: r.try_get("user_group_id")?,
            host_id: r.try_get("host_id")?,
            host_group_id: r.try_get("host_group_id")?,
            user_ids: arr("user_ids")?,
            user_group_ids: arr("user_group_ids")?,
            host_ids: arr("host_ids")?,
            host_group_ids: arr("host_group_ids")?,
            host_tag_selectors: arr("host_tag_selectors")?,
            credential_id: r.try_get("credential_id")?,
            credential_ids: arr("credential_ids")?,
            actions: arr("actions")?,
            date_start: r.try_get("date_start")?,
            date_expired: r.try_get("date_expired")?,
            enabled: r.try_get::<Option<bool>, _>("enabled")?.unwrap_or(false),
            created_at: r.try_get("created_at")?,
            status: r.try_get("status")?,
            requested_by: r.try_get("requested_by")?,
            approved_by: r.try_get("approved_by")?,
            approved_at: r.try_get("approved_at")?,
            request_kind: r.try_get("request_kind")?,
            reason: r.try_get("reason")?,
            request_duration_minutes: r.try_get("request_duration_minutes")?,
        })
    }

    /// `AuthorizationOut` as the response model serialises it.
    pub fn to_out(&self) -> Value {
        json!({
            "name": self.name, "user_id": self.user_id, "user_group_id": self.user_group_id,
            "host_id": self.host_id, "host_group_id": self.host_group_id,
            "user_ids": self.user_ids, "user_group_ids": self.user_group_ids,
            "host_ids": self.host_ids, "host_group_ids": self.host_group_ids,
            "host_tag_selectors": self.host_tag_selectors,
            "credential_id": self.credential_id, "credential_ids": self.credential_ids,
            "actions": self.actions,
            "date_start": util::iso_z_opt(self.date_start),
            "date_expired": util::iso_z_opt(self.date_expired),
            "id": self.id, "created_at": util::iso_z_opt(self.created_at),
            "enabled": self.enabled, "status": self.status,
            "requested_by": self.requested_by, "approved_by": self.approved_by,
            "approved_at": util::iso_z_opt(self.approved_at),
            "request_kind": self.request_kind, "reason": self.reason,
            "request_duration_minutes": self.request_duration_minutes,
        })
    }

    /// `accessrequest.beneficiaries`.
    pub fn beneficiaries(&self) -> HashSet<String> {
        let mut out: HashSet<String> = self.user_ids.iter().cloned().collect();
        if let Some(u) = self.user_id.as_ref().filter(|u| !u.is_empty()) {
            out.insert(u.clone());
        }
        if let Some(u) = self.requested_by.as_ref().filter(|u| !u.is_empty()) {
            out.insert(u.clone());
        }
        out
    }

    /// `guard_decision`: Err(()) means the 403.
    pub fn guard_decision(&self, actor_id: Option<&str>) -> Result<(), ()> {
        if self.request_kind.as_deref() != Some(USER_REQUEST) {
            return Ok(());
        }
        match actor_id {
            Some(a) if !a.is_empty() && !self.beneficiaries().contains(a) => Ok(()),
            _ => Err(()),
        }
    }

    /// `start_window`: Err(()) means the 409.
    pub fn start_window(&mut self, now: DateTime<Utc>) -> Result<(), ()> {
        if self.request_kind.as_deref() != Some(USER_REQUEST) {
            return Ok(());
        }
        let minutes = self.request_duration_minutes.unwrap_or(0);
        if minutes <= 0 {
            return Err(());
        }
        self.date_start = Some(now);
        self.date_expired = Some(now + Duration::minutes(minutes as i64));
        Ok(())
    }

    pub fn display_status(&self, now: DateTime<Utc>) -> String {
        if self.status == "active" && self.date_expired.map(|d| d < now).unwrap_or(false) {
            "expired".into()
        } else {
            self.status.clone()
        }
    }
}

pub const GUARD_MSG: &str =
    "an access request must be approved or rejected by someone other than the requester";

pub async fn fetch_authz(s: &S, id: &str) -> Res<Option<Authz>> {
    let row = sqlx::query(&format!("SELECT {AUTHZ_COLS} FROM za_authorizations WHERE id = $1"))
        .bind(id)
        .fetch_optional(&s.db)
        .await?;
    Ok(match row {
        Some(r) => Some(Authz::from_row(&r)?),
        None => None,
    })
}

fn jt(v: &[String]) -> String {
    util::json_text(&json!(v))
}

/// Insert a new row; returns it as the database stored it (created_at filled).
pub async fn insert_authz(s: &S, a: &Authz) -> Res<Authz> {
    let sql = format!(
        "INSERT INTO za_authorizations (id, name, user_id, user_group_id, host_id, host_group_id, \
user_ids, user_group_ids, host_ids, host_group_ids, host_tag_selectors, credential_id, credential_ids, \
actions, date_start, date_expired, enabled, created_at, status, requested_by, approved_by, approved_at, \
request_kind, reason, request_duration_minutes) VALUES ($1,$2,$3,$4,$5,$6,$7::text::json,$8::text::json,\
$9::text::json,$10::text::json,$11::text::json,$12,$13::text::json,$14::text::json,$15,$16,$17,now(),$18,$19,\
$20,$21,$22,$23,$24) RETURNING {AUTHZ_COLS}"
    );
    let r = sqlx::query(&sql)
        .bind(&a.id)
        .bind(&a.name)
        .bind(&a.user_id)
        .bind(&a.user_group_id)
        .bind(&a.host_id)
        .bind(&a.host_group_id)
        .bind(jt(&a.user_ids))
        .bind(jt(&a.user_group_ids))
        .bind(jt(&a.host_ids))
        .bind(jt(&a.host_group_ids))
        .bind(jt(&a.host_tag_selectors))
        .bind(&a.credential_id)
        .bind(jt(&a.credential_ids))
        .bind(jt(&a.actions))
        .bind(a.date_start)
        .bind(a.date_expired)
        .bind(a.enabled)
        .bind(&a.status)
        .bind(&a.requested_by)
        .bind(&a.approved_by)
        .bind(a.approved_at)
        .bind(&a.request_kind)
        .bind(&a.reason)
        .bind(a.request_duration_minutes)
        .fetch_one(&s.db)
        .await?;
    Ok(Authz::from_row(&r)?)
}

/// Write back every mutable column; returns the stored row.
pub async fn save_authz<'e, E>(ex: E, a: &Authz) -> Res<Authz>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let sql = format!(
        "UPDATE za_authorizations SET name=$2, user_id=$3, user_group_id=$4, host_id=$5, host_group_id=$6, \
user_ids=$7::text::json, user_group_ids=$8::text::json, host_ids=$9::text::json, host_group_ids=$10::text::json, \
host_tag_selectors=$11::text::json, credential_id=$12, credential_ids=$13::text::json, actions=$14::text::json, \
date_start=$15, date_expired=$16, enabled=$17, status=$18, requested_by=$19, approved_by=$20, approved_at=$21 \
WHERE id=$1 RETURNING {AUTHZ_COLS}"
    );
    let r = sqlx::query(&sql)
        .bind(&a.id)
        .bind(&a.name)
        .bind(&a.user_id)
        .bind(&a.user_group_id)
        .bind(&a.host_id)
        .bind(&a.host_group_id)
        .bind(jt(&a.user_ids))
        .bind(jt(&a.user_group_ids))
        .bind(jt(&a.host_ids))
        .bind(jt(&a.host_group_ids))
        .bind(jt(&a.host_tag_selectors))
        .bind(&a.credential_id)
        .bind(jt(&a.credential_ids))
        .bind(jt(&a.actions))
        .bind(a.date_start)
        .bind(a.date_expired)
        .bind(a.enabled)
        .bind(&a.status)
        .bind(&a.requested_by)
        .bind(&a.approved_by)
        .bind(a.approved_at)
        .fetch_one(ex)
        .await?;
    Ok(Authz::from_row(&r)?)
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

// ------------------------------------------------------------------ approval emails

/// `_send_approval_request_emails`: best effort, never fails the caller.
pub async fn send_approval_request_emails(s: &S, a: &Authz) {
    if let Err(e) = send_emails_inner(s, a).await {
        tracing::error!("approval email dispatch failed: {e:?}");
    }
}

async fn send_emails_inner(s: &S, a: &Authz) -> Res<()> {
    let bypass = rbac::users_with_bypass_role(s).await?;
    let rows = sqlx::query("SELECT id, username, email FROM za_users WHERE is_active IS TRUE")
        .fetch_all(&s.db)
        .await?;
    let mut recipients: Vec<(String, String)> = Vec::new();
    for r in &rows {
        let id: String = r.try_get("id")?;
        let email: Option<String> = r.try_get("email")?;
        if a.requested_by.as_deref() == Some(id.as_str()) {
            continue;
        }
        if let Some(e) = email.filter(|e| !e.is_empty()) {
            if bypass.contains(&id) {
                recipients.push((id, e));
            }
        }
    }
    if recipients.is_empty() {
        return Ok(());
    }
    let platform = crate::store::merged(
        crate::store::platform_defaults(),
        crate::store::setting_value(s, "platform").await?,
    );
    let base_url = match platform.get("app_public_url") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(u)) => u.trim_end_matches('/').to_string(),
        Some(v) if !crate::pyval::truthy(v) => String::new(),
        Some(_) => return Ok(()),
    };
    let expires_at = Utc::now() + Duration::days(EMAIL_TOKEN_LIFETIME_DAYS);
    let mut links: Vec<(Option<String>, Option<String>)> = Vec::new();
    let mut tx = s.db.begin().await?;
    for (uid, _) in &recipients {
        let (mut ap, mut re) = (None, None);
        for action in ["approve", "reject"] {
            let raw = crate::security::token_urlsafe(32);
            sqlx::query(
                "INSERT INTO za_authz_approval_tokens (id, authorization_id, approver_user_id, action, \
token_hash, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,now())",
            )
            .bind(util::new_id())
            .bind(&a.id)
            .bind(uid)
            .bind(action)
            .bind(sha256_hex(&raw))
            .bind(expires_at)
            .execute(&mut *tx)
            .await?;
            if !base_url.is_empty() {
                let link = format!("{base_url}/api/v1/authorizations/email-action?token={raw}");
                if action == "approve" {
                    ap = Some(link);
                } else {
                    re = Some(link);
                }
            }
        }
        links.push((ap, re));
    }
    tx.commit().await?;
    let requester_name: String = match &a.requested_by {
        Some(rb) if !rb.is_empty() => crate::store::user_by_id(s, rb)
            .await?
            .map(|u| u.username)
            .unwrap_or_default(),
        _ => String::new(),
    };
    let sends = recipients.iter().zip(links.iter()).map(|((_, to), (ap, re))| {
        let (subject, body) = build_approval_email(
            a,
            ap.as_deref(),
            re.as_deref(),
            &requester_name,
            EMAIL_TOKEN_LIFETIME_DAYS,
        );
        let to = to.clone();
        async move {
            if let Err(e) = crate::mailer::send_mail(s, &to, &subject, &body, None, None).await {
                tracing::warn!("approval email send failed to {to}: {e}");
            }
        }
    });
    futures_util::future::join_all(sends).await;
    Ok(())
}

// ------------------------------------------------------------------ inventory

fn svc_token(s: &S) -> Option<String> {
    sr_servicetoken::mint(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.service_jwt_secret,
        sr_servicetoken::DEFAULT_TTL_SECONDS,
        None,
    )
    .ok()
}

pub struct HostAccounts {
    pub host_name: String,
    /// (id, name, username)
    pub accounts: Vec<(String, String, String)>,
}

/// `_host_accounts`: Err is the HTTP failure (404 / 503).
pub async fn host_accounts(s: &S, host_id: &str) -> Res<HostAccounts> {
    let tok = svc_token(s).ok_or(fapi::Fail::Unhandled)?;
    let resp = s
        .http
        .get(format!(
            "{}/api/v1/internal/hosts/{}/accounts",
            s.cfg.inventory_service_url, host_id
        ))
        .timeout(std::time::Duration::from_secs(5))
        .header("X-Service-Token", tok)
        .send()
        .await;
    let resp = match resp {
        Ok(r) => r,
        Err(_) => return fapi::http(503, "inventory unavailable"),
    };
    match resp.status().as_u16() {
        404 => return fapi::http(404, "host not found"),
        200 => {}
        _ => return fapi::http(503, "inventory unavailable"),
    }
    let data: Value = resp.json().await.map_err(|_| fapi::Fail::Unhandled)?;
    let mut accounts = Vec::new();
    if let Some(list) = data.get("accounts").filter(|v| crate::pyval::truthy(v)) {
        for a in list.as_array().ok_or(fapi::Fail::Unhandled)? {
            let id = a.get("id").and_then(Value::as_str).ok_or(fapi::Fail::Unhandled)?;
            let sget = |k: &str| -> String {
                a.get(k)
                    .filter(|v| crate::pyval::truthy(v))
                    .map(crate::pyval::py_str)
                    .unwrap_or_default()
            };
            let username = sget("username");
            let name = {
                let n = sget("name");
                if n.is_empty() { username.clone() } else { n }
            };
            accounts.push((id.to_string(), name, username));
        }
    }
    let host_name = data
        .get("host")
        .and_then(|h| h.get("name"))
        .filter(|v| crate::pyval::truthy(v))
        .map(crate::pyval::py_str)
        .unwrap_or_default();
    Ok(HostAccounts { host_name, accounts })
}

/// host_tree `_host_group_exists`.
pub async fn host_group_exists(s: &S, group_id: &str) -> Res<bool> {
    let tok = svc_token(s).ok_or(fapi::Fail::Unhandled)?;
    let mut rb = s
        .http
        .get(format!("{}/api/v1/host-groups/{}", s.cfg.inventory_service_url, group_id))
        .timeout(std::time::Duration::from_secs(5))
        .header("X-Service-Token", tok);
    if let Ok(Some((k, v))) = sr_servicetoken::reader::read_header(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.identity_signing_key,
        None,
    ) {
        rb = rb.header(k, v);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(_) => return fapi::http(503, "inventory unavailable"),
    };
    match resp.status().as_u16() {
        404 => Ok(false),
        200 => Ok(true),
        _ => fapi::http(503, "inventory unavailable"),
    }
}

async fn group_members_or_none(s: &S, groups: &BTreeSet<String>) -> Option<HashSet<String>> {
    let tok = svc_token(s)?;
    let resp = s
        .http
        .get(crate::util::with_params(
            format!("{}/api/v1/internal/host-group-members", s.cfg.inventory_service_url),
            &[("group_ids", groups.iter().cloned().collect::<Vec<_>>().join(","))],
        ))
        .timeout(std::time::Duration::from_secs(5))
        .header("X-Service-Token", tok)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    Some(util::str_list(&v.get("host_ids").cloned()).into_iter().collect())
}

async fn hosts_in_groups(s: &S, groups: &BTreeSet<String>) -> HashSet<String> {
    if groups.is_empty() {
        return HashSet::new();
    }
    group_members_or_none(s, groups).await.unwrap_or_default()
}

async fn hosts_by_tags(
    s: &S,
    selectors: &BTreeSet<String>,
    host_id: Option<&str>,
) -> std::collections::BTreeMap<String, HashSet<String>> {
    let mut out = std::collections::BTreeMap::new();
    if selectors.is_empty() {
        return out;
    }
    let found = async {
        let tok = svc_token(s)?;
        let mut params: Vec<(&str, String)> =
            selectors.iter().map(|x| ("selectors", x.clone())).collect();
        if let Some(h) = host_id.filter(|h| !h.is_empty()) {
            params.push(("host_id", h.to_string()));
        }
        let resp = s
            .http
            .get(crate::util::with_params(
                format!("{}/api/v1/internal/host-tag-members", s.cfg.inventory_service_url),
                &params,
            ))
            .timeout(std::time::Duration::from_secs(5))
            .header("X-Service-Token", tok)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let v: Value = resp.json().await.ok()?;
        Some(v.get("selectors").cloned().unwrap_or(Value::Null))
    }
    .await;
    for sel in selectors {
        let set: HashSet<String> = match &found {
            Some(m) => util::str_list(&m.get(sel).cloned()).into_iter().collect(),
            None => HashSet::new(),
        };
        out.insert(sel.clone(), set);
    }
    out
}

// ------------------------------------------------------------------ authz_host_ids / authz_resolve

fn matches_principal(a: &Authz, user_id: &str, groups: &HashSet<String>) -> bool {
    let mut users: HashSet<&str> = a.user_ids.iter().map(String::as_str).collect();
    if let Some(u) = a.user_id.as_deref().filter(|u| !u.is_empty()) {
        users.insert(u);
    }
    if users.contains(user_id) {
        return true;
    }
    let mut ug: HashSet<&str> = a.user_group_ids.iter().map(String::as_str).collect();
    if let Some(g) = a.user_group_id.as_deref().filter(|g| !g.is_empty()) {
        ug.insert(g);
    }
    ug.iter().any(|g| groups.contains(*g))
}

fn authz_hosts(a: &Authz) -> HashSet<String> {
    let mut h: HashSet<String> = a.host_ids.iter().cloned().collect();
    if let Some(x) = a.host_id.as_ref().filter(|x| !x.is_empty()) {
        h.insert(x.clone());
    }
    h
}

fn authz_host_groups(a: &Authz) -> BTreeSet<String> {
    let mut h: BTreeSet<String> = a.host_group_ids.iter().cloned().collect();
    if let Some(x) = a.host_group_id.as_ref().filter(|x| !x.is_empty()) {
        h.insert(x.clone());
    }
    h
}

async fn enabled_authorizations(s: &S) -> Res<Vec<Authz>> {
    let rows = sqlx::query(&format!(
        "SELECT {AUTHZ_COLS} FROM za_authorizations WHERE enabled IS TRUE"
    ))
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(Authz::from_row(r)?);
    }
    Ok(out)
}

async fn user_group_ids(s: &S, user_id: &str) -> Res<HashSet<String>> {
    let v: Vec<String> =
        sqlx::query_scalar("SELECT group_id FROM za_user_group_members WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&s.db)
            .await?;
    Ok(v.into_iter().collect())
}

/// `authz_host_ids(user_id, strict=False, include_view=True)`: (is_admin, host ids).
pub async fn authz_host_ids_view(s: &S, user_id: &str) -> Res<(bool, HashSet<String>)> {
    if crate::store::user_by_id(s, user_id).await?.is_none() {
        return Ok((false, HashSet::new()));
    }
    if sr_rbaccore::bypasses_authz(&rbac::effective_roles(s, user_id).await?) {
        return Ok((true, HashSet::new()));
    }
    let groups = user_group_ids(s, user_id).await?;
    let now = Utc::now();
    let mut host_ids: HashSet<String> = HashSet::new();
    let mut host_groups: BTreeSet<String> = BTreeSet::new();
    let mut tags: BTreeSet<String> = BTreeSet::new();
    for a in enabled_authorizations(s).await? {
        if a.date_start.map(|d| d > now).unwrap_or(false) {
            continue;
        }
        if a.date_expired.map(|d| d < now).unwrap_or(false) {
            continue;
        }
        if !matches_principal(&a, user_id, &groups) {
            continue;
        }
        host_ids.extend(authz_hosts(&a));
        host_groups.extend(authz_host_groups(&a));
        tags.extend(a.host_tag_selectors.iter().filter(|t| !t.is_empty()).cloned());
    }
    host_ids.extend(hosts_in_groups(s, &host_groups).await);
    for (_, m) in hosts_by_tags(s, &tags, None).await {
        host_ids.extend(m);
    }
    // view membership
    let gl: Vec<String> = groups.iter().cloned().collect();
    let rows = sqlx::query(
        "SELECT host_group_id, tag_selector FROM za_host_group_viewers \
         WHERE user_id = $1 OR user_group_id = ANY($2)",
    )
    .bind(user_id)
    .bind(&gl)
    .fetch_all(&s.db)
    .await?;
    let mut vg = BTreeSet::new();
    let mut vt = BTreeSet::new();
    for r in &rows {
        if let Some(g) = r.try_get::<Option<String>, _>("host_group_id")?.filter(|g| !g.is_empty()) {
            vg.insert(g);
        }
        if let Some(t) = r.try_get::<Option<String>, _>("tag_selector")?.filter(|t| !t.is_empty()) {
            vt.insert(t);
        }
    }
    let mut seen = hosts_in_groups(s, &vg).await;
    for (_, m) in hosts_by_tags(s, &vt, None).await {
        seen.extend(m);
    }
    for h in seen {
        host_ids.insert(h);
    }
    Ok((false, host_ids))
}

/// `authz_resolve(user_id, host_id)`: (actions, credential_ids).
pub async fn authz_resolve(s: &S, user_id: &str, host_id: &str) -> Res<(Vec<String>, Vec<String>)> {
    let groups = user_group_ids(s, user_id).await?;
    let now = Utc::now();
    let cands = enabled_authorizations(s).await?;
    let mut member_hosts: std::collections::HashMap<String, HashSet<String>> = Default::default();
    for a in &cands {
        let hg = authz_host_groups(a);
        let key = hg.iter().cloned().collect::<Vec<_>>().join(",");
        if !key.is_empty() && !member_hosts.contains_key(&key) {
            let m = hosts_in_groups(s, &hg).await;
            member_hosts.insert(key, m);
        }
    }
    let mut all_sel: BTreeSet<String> = BTreeSet::new();
    for a in &cands {
        all_sel.extend(a.host_tag_selectors.iter().filter(|t| !t.is_empty()).cloned());
    }
    let tag_hosts = hosts_by_tags(s, &all_sel, Some(host_id)).await;
    let mut qualifying: Vec<(u8, &Authz)> = Vec::new();
    for a in &cands {
        if a.date_start.map(|d| d > now).unwrap_or(false) {
            continue;
        }
        if a.date_expired.map(|d| d < now).unwrap_or(false) {
            continue;
        }
        if !matches_principal(a, user_id, &groups) {
            continue;
        }
        let direct = authz_hosts(a).contains(host_id);
        let key = authz_host_groups(a).iter().cloned().collect::<Vec<_>>().join(",");
        let by_group = member_hosts.get(&key).map(|m| m.contains(host_id)).unwrap_or(false);
        let by_tag = a
            .host_tag_selectors
            .iter()
            .filter(|t| !t.is_empty())
            .any(|t| tag_hosts.get(t).map(|m| m.contains(host_id)).unwrap_or(false));
        let group = by_group || by_tag;
        if !direct && !group {
            continue;
        }
        let has_cred = a.credential_id.as_deref().map(|c| !c.is_empty()).unwrap_or(false)
            || !a.credential_ids.is_empty();
        let rank = if direct && has_cred {
            0
        } else if direct {
            1
        } else if has_cred {
            2
        } else {
            3
        };
        qualifying.push((rank, a));
    }
    let Some(best) = qualifying.iter().map(|(r, _)| *r).min() else {
        return Ok((vec![], vec![]));
    };
    let first = qualifying.iter().find(|(r, _)| *r == best).map(|(_, a)| *a).unwrap();
    let creds: Vec<String> = if !first.credential_ids.is_empty() {
        first.credential_ids.clone()
    } else {
        first.credential_id.clone().filter(|c| !c.is_empty()).into_iter().collect()
    };
    let mut actions: Vec<String> = Vec::new();
    for (r, a) in &qualifying {
        if *r != best {
            continue;
        }
        for act in &a.actions {
            if !actions.contains(act) {
                actions.push(act.clone());
            }
        }
    }
    Ok((actions, creds))
}

/// `can_see_host`.
pub async fn can_see_host(s: &S, user_id: &str, host_id: &str, kiosk: Option<&str>) -> Res<bool> {
    if let Some(k) = kiosk.filter(|k| !k.is_empty()) {
        if k != host_id {
            return Ok(false);
        }
    }
    let roles = rbac::effective_roles(s, user_id).await?;
    if roles.iter().any(|r| matches!(r.as_str(), "superadmin" | "admin" | "support")) {
        return Ok(true);
    }
    let (is_admin, hosts) = authz_host_ids_view(s, user_id).await?;
    Ok(is_admin || hosts.contains(host_id))
}

/// `has_login`.
pub async fn has_login(s: &S, user_id: &str, host_id: &str) -> Res<bool> {
    let (actions, creds) = authz_resolve(s, user_id, host_id).await?;
    Ok((actions.is_empty() || actions.iter().any(|a| a == "ssh"))
        && (!creds.is_empty() || actions.iter().any(|a| a == "manual_account")))
}

#[cfg(test)]
mod duration_tests {
    use super::*;

    #[test]
    fn labels_are_readable_and_every_length_fits_the_column() {
        assert_eq!(duration_label(15_778_080), "30 years");
        assert_eq!(duration_label(61), "61 minutes");
        assert!(DURATIONS.iter().all(|(_, m, _)| i32::try_from(*m).is_ok()));
    }
}
