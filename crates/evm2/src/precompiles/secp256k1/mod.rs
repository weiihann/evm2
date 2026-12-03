//! `ecrecover` precompile.
//!
//! Depending on enabled features, it will use different implementations of `ecrecover`.
//! * [`k256`](https://crates.io/crates/k256) - uses maintained pure rust lib `k256`, it is perfect
//!   use for no_std environments.
//! * [`secp256k1`](https://crates.io/crates/secp256k1) - uses `bitcoin_secp256k1` lib, it is a C
//!   implementation of secp256k1 used in bitcoin core. It is faster than k256 and enabled by
//!   default and in std environment.
//!
//! Order of preference is `secp256k1` -> `k256`. Where if no features are enabled, it will use
//! `k256`.
//!
//! Input format:
//! [32 bytes for message][64 bytes for signature][1 byte for recovery id]
//!
//! Output format:
//! [32 bytes for recovered address]

#[cfg(feature = "secp256k1")]
pub(crate) mod bitcoin_secp256k1;
pub(crate) mod k256;

use crate::{
    interpreter::GasTracker,
    precompiles::{PrecompileOutput, PrecompileResult},
    utils::right_pad,
};
use alloy_primitives::Bytes;

/// `ecrecover` precompile function. Read more about input and output format in [this module
/// docs](self).
pub fn run(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    const ECRECOVER_BASE: u64 = 3_000;

    run_with_gas_cost(input, ECRECOVER_BASE, gas)
}

/// `ecrecover` precompile function charging `gas_cost`.
pub fn run_with_gas_cost(input: &[u8], gas_cost: u64, gas: &mut GasTracker) -> PrecompileResult {
    gas.spend(gas_cost)?;

    let input = right_pad::<128>(input);

    // `v` must be a 32-byte big-endian integer equal to 27 or 28.
    if !(input[32..63].iter().all(|&b| b == 0) && matches!(input[63], 27 | 28)) {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }

    let msg = input.first_chunk().unwrap();
    let recid = input[63] - 27;
    let sig = input.last_chunk().unwrap();

    let res = crate::precompiles::crypto().secp256k1_ecrecover(sig, recid, msg).ok();
    let out = res.map(|o| o.into()).unwrap_or_default();
    Ok(PrecompileOutput::new(out))
}

pub(crate) fn ecrecover_bytes(sig: &[u8; 64], recid: u8, msg: &[u8; 32]) -> Option<[u8; 32]> {
    ecrecover(sig.into(), recid, msg.into()).ok().map(|address| address.0)
}

// Select the correct implementation based on the enabled features.
core::cfg_select! {
    feature = "secp256k1" => {
        pub(crate) use bitcoin_secp256k1::ecrecover;
    }
    _ => {
        pub(crate) use k256::ecrecover;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precompiles::PrecompileHalt;
    use alloy_primitives::hex;

    #[test]
    fn run_with_gas_cost_spends_gas_cost() {
        let input = hex!(
            "18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c"
            "000000000000000000000000000000000000000000000000000000000000001c"
            "73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f"
            "eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549"
        );
        let address = hex!("000000000000000000000000a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
        let spent = |gas_limit, recover: &dyn Fn(&mut GasTracker) -> PrecompileResult| {
            let mut gas = GasTracker::new(gas_limit);
            recover(&mut gas)
                .map(|output| (gas.spent(), output.bytes().to_vec()))
                .map_err(|err| err.as_halt().cloned())
        };
        let ethereum = |gas: &mut GasTracker| run(&input, gas);
        let custom = |gas: &mut GasTracker| run_with_gas_cost(&input, 3_500, gas);

        assert_eq!(spent(3_000, &ethereum), Ok((3_000, address.to_vec())));
        assert_eq!(spent(2_999, &ethereum), Err(Some(PrecompileHalt::OutOfGas)));
        assert_eq!(spent(3_500, &custom), Ok((3_500, address.to_vec())));
        assert_eq!(spent(3_499, &custom), Err(Some(PrecompileHalt::OutOfGas)));
    }
}
