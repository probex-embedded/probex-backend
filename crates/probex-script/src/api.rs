// SPDX-License-Identifier: BSD-3-Clause
//! Public ProbeX script API signatures and vendor error mapping.

#[derive(Clone, Copy, Debug)]
pub enum ApiArgument {
    Integer(crate::lang::IntType),
    Text,
    DfpMessageValue,
    ReadU32,
    WriteU32,
}
pub struct ApiSignature {
    pub parameters: &'static [ApiArgument],
    pub min_args: usize,
    pub result: crate::lang::IntType,
}
impl ApiArgument {
    pub fn declared_type(self) -> crate::lang::IntType {
        use crate::lang::IntType;
        match self {
            Self::Integer(t) => t,
            Self::Text => IntType::ConstPtrI8,
            Self::DfpMessageValue => IntType::U64,
            Self::ReadU32 => IntType::ConstPtrU32,
            Self::WriteU32 => IntType::PtrU32,
        }
    }
}
/// One signature catalog serves preflight arity, argument types and runtime results.
pub fn api_signature(name: &str) -> Option<ApiSignature> {
    use crate::lang::IntType;
    use ApiArgument::*;
    const WORD: ApiArgument = Integer(IntType::U32);
    const SIGNED: ApiArgument = Integer(IntType::I32);
    const BYTE: ApiArgument = Integer(IntType::U8);
    const HALF: ApiArgument = Integer(IntType::U16);
    const WIDE: ApiArgument = Integer(IntType::U64);
    let (parameters, result): (&'static [ApiArgument], IntType) = match name {
        "PROBEX_SWO_Prescaler" => (&[WORD], IntType::U64),
        "PROBEX_SWO_AfterTpiu" => (&[], IntType::U64),
        "PROBEX_SWO_Edit" | "PROBEX_SWO_Stable" => (&[WORD, WORD, WORD], IntType::U64),
        "PROBEX_SWO_Require" | "PROBEX_SWO_SetAlias" => (&[WORD, WORD, WORD, WORD], IntType::U64),
        "PROBEX_MEM_ReadU8" => (&[WORD], IntType::U8),
        "PROBEX_MEM_ReadU16" => (&[WORD], IntType::U16),
        "PROBEX_MEM_ReadU32" | "PROBEX_DMI_Read" | "PROBEX_ReadRegister" => (&[WORD], IntType::U32),
        "PROBEX_ARM_DPRead" => (&[WORD], IntType::U32),
        "PROBEX_ARM_APRead" => (&[WORD, WORD], IntType::U32),
        "PROBEX_ARM_DPWrite" => (&[WORD, WORD], IntType::I32),
        "PROBEX_ARM_APWrite" => (&[WORD, WORD, WORD], IntType::I32),
        "PROBEX_ARM_SelectAP" | "PROBEX_ARM_NReset" => (&[WORD], IntType::I32),
        "PROBEX_ARM_SwdConnect" | "PROBEX_ARM_PowerUp" => (&[], IntType::U32),
        "PROBEX_DFP_Access" => (&[WORD, WIDE, WIDE, WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_AccessEx" => (&[WORD, WIDE, WIDE, WIDE, WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_SwjSequence" => (&[WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_JtagSequence" => (&[WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_BatchBegin" | "PROBEX_DFP_BatchEnd" => (&[], IntType::U64),
        "PROBEX_DFP_BatchValue" => (&[WIDE], IntType::U64),
        "PROBEX_DFP_TimeUs" | "PROBEX_DFP_Connection" => (&[], IntType::U64),
        "PROBEX_DFP_DelayUs" | "PROBEX_DFP_HookValue" | "PROBEX_DFP_Protocol" => {
            (&[WIDE], IntType::U64)
        }
        "PROBEX_DFP_Pins" => (&[WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_SwdTargetSelect" => (&[WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_JtagPort" => (&[WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_DefaultPort" => (&[WIDE], IntType::U64),
        "PROBEX_DFP_DefaultApV2" => (&[WIDE], IntType::U64),
        "PROBEX_DFP_Unsupported" => (&[Text], IntType::U64),
        "PROBEX_DFP_Message" => (
            &[
                WIDE,
                Text,
                DfpMessageValue,
                DfpMessageValue,
                DfpMessageValue,
                DfpMessageValue,
            ],
            IntType::U64,
        ),
        "PROBEX_DFP_Query" => (&[WIDE, Text, WIDE], IntType::U64),
        "PROBEX_DFP_QueryValue" | "PROBEX_DFP_FilePathExists" => (&[Text, WIDE], IntType::U64),
        "PROBEX_DFP_BufferSet" => (&[WIDE, WIDE, WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_BufferGet" => (&[WIDE, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_BufferSize" => (&[WIDE], IntType::U64),
        "PROBEX_DFP_BufferRead" | "PROBEX_DFP_BufferWrite" => (
            &[WIDE, WIDE, WIDE, WIDE, WIDE, WIDE, WIDE, WIDE],
            IntType::U64,
        ),
        "PROBEX_DFP_BufferStreamIn" | "PROBEX_DFP_BufferStreamOut" => {
            (&[WIDE, WIDE, WIDE, Text, WIDE, WIDE], IntType::U64)
        }
        "PROBEX_DFP_FlashWriteBuffer" => (
            &[WIDE, WIDE, WIDE, WIDE, WIDE, WIDE, WIDE, WIDE],
            IntType::U64,
        ),
        "PROBEX_DFP_FlashLoadAlgorithm" => (&[Text, WIDE, WIDE], IntType::U64),
        "PROBEX_DFP_RunApplication" | "PROBEX_DFP_RunPythonScript" => {
            (&[Text, Text, Text, WIDE], IntType::U64)
        }
        "PROBEX_JTAG_Transfer" => (&[WORD, WORD, WORD], IntType::U32),
        "PROBEX_MEM_WriteU8" => (&[WORD, BYTE], IntType::I32),
        "PROBEX_MEM_WriteU16" => (&[WORD, HALF], IntType::I32),
        "PROBEX_MEM_WriteU32"
        | "PROBEX_WriteRegister"
        | "PROBEX_DMI_Write"
        | "PROBEX_RISCV_DMI_WriteReg"
        | "PROBEX_MEM_Preserve" => (&[WORD, WORD], IntType::I32),
        "PROBEX_ExposeCSR"
        | "PROBEX_SelectHart"
        | "PROBEX_TIF_SetSpeed"
        | "PROBEX_JTAG_WriteClocks" => (&[WORD], IntType::I32),
        "PROBEX_SYS_Sleep"
        | "PROBEX_RISCV_DMI_ClearState"
        | "PROBEX_Abort"
        | "PROBEX_MEM_Restore" => (&[SIGNED], IntType::I32),
        "PROBEX_TARGET_Halt"
        | "PROBEX_ResetHalt"
        | "PROBEX_Hart"
        | "PROBEX_HartCount"
        | "PROBEX_JTAG_Reset"
        | "PROBEX_RISCV_DMI_AutodetectDMISettings"
        | "PROBEX_TARGET_IsHalted"
        | "PROBEX_GetTime" => (&[], IntType::I32),
        "PROBEX_JTAG_Write" | "PROBEX_DeclareFlashBank" | "PROBEX_RISCV_DMI_SetDMISettings" => {
            (&[WORD, WORD, WORD], IntType::I32)
        }
        "PROBEX_MEM_Fill" => (&[WORD, WORD, BYTE], IntType::I32),
        "PROBEX_ConfigureFlash" => (&[WORD, WORD, WORD, WORD, WORD], IntType::I32),
        "PROBEX_RISCV_DMI_ReadReg" => (&[WORD, WriteU32], IntType::I32),
        "PROBEX_RISCV_DMI_ReadRegMultiple" => (&[WORD, WriteU32, WORD], IntType::I32),
        "PROBEX_RISCV_DMI_WriteRegMultiple" => (&[WORD, ReadU32, WORD], IntType::I32),
        "PROBEX_SYS_Report" => (&[Text], IntType::I32),
        "PROBEX_SYS_Report1" => (&[Text, SIGNED], IntType::I32),
        _ => return None,
    };
    Some(ApiSignature {
        min_args: match name {
            "PROBEX_ConfigureFlash" => 4,
            "PROBEX_DFP_Message" => 2,
            _ => parameters.len(),
        },
        parameters,
        result,
    })
}
pub fn uptime_ms() -> i64 {
    static START: std::sync::OnceLock<crate::Instant> = std::sync::OnceLock::new();
    START.get_or_init(crate::Instant::now).elapsed().as_millis() as u32 as i64
}

pub fn dmi_error(error: &str) -> i64 {
    let error = error.to_ascii_lowercase();
    if error.contains("timeout") || error.contains("timed out") {
        -2
    } else if error.contains("exception") || error.contains("abort") || error.contains("io_fault") {
        -3
    } else {
        -1
    }
}

pub fn vendor_status(name: &str, result: Result<i64, String>) -> Result<i64, String> {
    if name.starts_with("PROBEX_RISCV_DMI_") {
        result.or_else(|e| Ok(dmi_error(&e)))
    } else if name.starts_with("PROBEX_MEM_Write")
        || matches!(
            name,
            "PROBEX_MEM_Preserve"
                | "PROBEX_MEM_Restore"
                | "PROBEX_MEM_Fill"
                | "PROBEX_TARGET_Halt"
                | "PROBEX_TARGET_IsHalted"
        )
    {
        result.or(Ok(-1))
    } else {
        result
    }
}
