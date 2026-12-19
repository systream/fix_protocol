pub const BEGIN_SEQ_NO: u32 = 7;
pub const END_SEQ_NO: u32 = 16;
pub const NEW_SEQ_NO: u32 = 36;
pub const TEXT: u32 = 58;
pub const TEST_REQ_ID: u32 = 112;
pub const GAP_FILL_FLAG: u32 = 123;
pub const RESET_SEQ_NUM_FLAG: u32 = 141;


pub const ENCRYP_METHOD: u32 = 98;
pub const HEART_BT_INT: u32 = 108;


// header fields

pub const BEGIN_STRING: u32 = 8;
pub const BODY_LENGTH: u32 = 9;
pub const MSG_TYPE: u32 = 35;
pub const SENDER_COMP_ID: u32 = 49;
pub const TARGET_COMP_ID: u32 = 56;
pub const ON_BEHALF_COMP_ID: u32 = 115;
pub const DELIVER_TO_COMP_ID: u32 = 128;
pub const SECURE_DATA_LEN: u32 = 90;
pub const SECURE_DATA: u32 = 91;
pub const MSG_SEQ_NUM: u32 = 34;
pub const SENDER_SUB_ID: u32 = 50; 
pub const TARGET_SUB_ID: u32 = 57;
pub const ON_BEHALF_SUB_ID: u32 = 116;
pub const DELIVER_TO_SUB_ID: u32 = 129;
pub const POSS_DUP_FLAG: u32 = 43;
pub const POSS_RESEND: u32 = 97;
pub const SENDING_TIME: u32 = 52;
pub const ORIG_SENDING_TIME: u32 = 122;

pub const HEADER_FIELDS: [u32; 17] = [
    BEGIN_STRING,
    BODY_LENGTH,
    MSG_TYPE,
    SENDER_COMP_ID,
    TARGET_COMP_ID,
    ON_BEHALF_COMP_ID,
    DELIVER_TO_COMP_ID,
    SECURE_DATA_LEN,
    SECURE_DATA,
    MSG_SEQ_NUM,
    SENDER_SUB_ID,
    TARGET_SUB_ID,
    ON_BEHALF_SUB_ID,
    DELIVER_TO_SUB_ID,
    POSS_DUP_FLAG,
    POSS_RESEND,
    SENDING_TIME
];


// trailer fields
pub const CHECK_SUM: u32 = 10;

