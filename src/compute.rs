//! One bounded deterministic workload with interchangeable CPU and GPU backends.

use std::{ptr, thread, time::Instant};

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
};
use opencl3::{
    command_queue::CommandQueue,
    context::Context,
    device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices},
    kernel::{ExecuteKernel, Kernel},
    memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_WRITE_ONLY},
    program::Program,
    types::CL_BLOCKING,
};

use crate::{Error, Result};

const MAX_ELEMENTS: u32 = 4 * 1024 * 1024;
const MAX_ROUNDS: u32 = 4_096;
const MAX_WORK: u64 = 1_000_000_000;
const KERNEL: &str = r#"
kernel void transform(global const uint* input, global uint* output, uint rounds) {
    size_t i = get_global_id(0);
    uint x = input[i];
    for (uint r = 0; r < rounds; r++) {
        x = x * 1664525u + 1013904223u;
        x ^= x >> 16;
    }
    output[i] = x;
}"#;

pub(crate) fn cpu_threads() -> usize {
    thread::available_parallelism().map_or(1, usize::from)
}

pub(crate) fn gpu_available() -> bool {
    get_all_devices(CL_DEVICE_TYPE_GPU).is_ok_and(|devices| {
        devices
            .into_iter()
            .map(Device::new)
            .any(|device| device.available().unwrap_or(false))
    })
}

pub(crate) fn validate(backend: &str, elements: u32, rounds: u32) -> Result<()> {
    if !matches!(backend, "cpu" | "gpu" | "all")
        || elements == 0
        || (backend == "all" && elements < 2)
        || elements > MAX_ELEMENTS
        || rounds == 0
        || rounds > MAX_ROUNDS
        || u64::from(elements) * u64::from(rounds) > MAX_WORK
    {
        return Err(Error::Invalid("invalid or excessive compute job"));
    }
    Ok(())
}

pub(crate) fn execute(backend: &str, elements: u32, rounds: u32, seed: u32) -> Result<Value> {
    validate(backend, elements, rounds)?;
    let start = Instant::now();
    let output = match backend {
        "cpu" => cpu(elements, rounds, seed)?,
        "gpu" => gpu(elements, rounds, seed)?,
        "all" => all(elements, rounds, seed)?,
        _ => unreachable!(),
    };
    result(backend, output, elements, rounds, start)
}

pub(crate) fn verify_result(
    value: &Value,
    backend: &str,
    elements: u32,
    rounds: u32,
) -> Result<(String, Id, u64)> {
    let field = |name| {
        let Value::Map(fields) = value else {
            return None;
        };
        fields
            .iter()
            .find_map(|(key, value)| (key.as_text() == Some(name)).then_some(value))
    };
    if field("backend").and_then(Value::as_text) != Some(backend)
        || field("elements").and_then(Value::as_u64) != Some(u64::from(elements))
        || field("rounds").and_then(Value::as_u64) != Some(u64::from(rounds))
    {
        return Err(Error::Invalid("compute result does not match request"));
    }
    Ok((
        field("device")
            .and_then(Value::as_text)
            .ok_or(Error::Invalid("malformed compute device"))?
            .to_owned(),
        Id::from_value(
            field("digest").ok_or(Error::Invalid("malformed compute digest"))?,
            Some(IdKind::Content),
        )
        .map_err(Error::external)?,
        field("duration_us")
            .and_then(Value::as_u64)
            .ok_or(Error::Invalid("malformed compute duration"))?,
    ))
}

struct Output {
    device: String,
    values: Vec<u32>,
}

fn cpu(elements: u32, rounds: u32, seed: u32) -> Result<Output> {
    let mut values = input(elements, seed);
    let threads = cpu_threads();
    let chunk = values.len().div_ceil(threads);
    thread::scope(|scope| {
        for values in values.chunks_mut(chunk) {
            scope.spawn(move || transform(values, rounds));
        }
    });
    Ok(Output {
        device: format!("{threads} logical CPU threads"),
        values,
    })
}

fn gpu(elements: u32, rounds: u32, seed: u32) -> Result<Output> {
    let device = get_all_devices(CL_DEVICE_TYPE_GPU)
        .map_err(Error::external)?
        .into_iter()
        .map(Device::new)
        .filter(|device| device.available().unwrap_or(false))
        .max_by_key(|device| {
            (
                !device.host_unified_memory().unwrap_or(true),
                device.global_mem_size().unwrap_or(0),
            )
        })
        .ok_or(Error::Invalid("no usable OpenCL GPU"))?;
    let context = Context::from_device(&device).map_err(Error::external)?;
    let queue = CommandQueue::create_default(&context, 0).map_err(Error::external)?;
    let program =
        Program::create_and_build_from_source(&context, KERNEL, "").map_err(Error::external)?;
    let kernel = Kernel::create(&program, "transform").map_err(Error::external)?;
    let mut values = input(elements, seed);
    let mut source =
        unsafe { Buffer::<u32>::create(&context, CL_MEM_READ_ONLY, values.len(), ptr::null_mut()) }
            .map_err(Error::external)?;
    let output = unsafe {
        Buffer::<u32>::create(&context, CL_MEM_WRITE_ONLY, values.len(), ptr::null_mut())
    }
    .map_err(Error::external)?;
    unsafe { queue.enqueue_write_buffer(&mut source, CL_BLOCKING, 0, &values, &[]) }
        .map_err(Error::external)?;
    let event = unsafe {
        ExecuteKernel::new(&kernel)
            .set_arg(&source)
            .set_arg(&output)
            .set_arg(&rounds)
            .set_global_work_size(values.len())
            .enqueue_nd_range(&queue)
    }
    .map_err(Error::external)?;
    unsafe { queue.enqueue_read_buffer(&output, CL_BLOCKING, 0, &mut values, &[event.get()]) }
        .map_err(Error::external)?;
    Ok(Output {
        device: format!(
            "{} ({} MiB)",
            device.name().map_err(Error::external)?,
            device.global_mem_size().map_err(Error::external)? / 1024 / 1024
        ),
        values,
    })
}

fn all(elements: u32, rounds: u32, seed: u32) -> Result<Output> {
    let cpu_elements = elements / 2;
    let gpu_elements = elements - cpu_elements;
    let cpu = thread::spawn(move || cpu(cpu_elements, rounds, seed));
    let gpu = thread::spawn(move || gpu(gpu_elements, rounds, seed.wrapping_add(cpu_elements)));
    let mut cpu = cpu
        .join()
        .map_err(|_| Error::Invalid("CPU worker panicked"))??;
    let gpu = gpu
        .join()
        .map_err(|_| Error::Invalid("GPU worker panicked"))??;
    cpu.values.extend(gpu.values);
    Ok(Output {
        device: format!("{} + {}", cpu.device, gpu.device),
        values: cpu.values,
    })
}

fn input(elements: u32, seed: u32) -> Vec<u32> {
    (0..elements)
        .map(|index| seed.wrapping_add(index))
        .collect()
}

fn transform(values: &mut [u32], rounds: u32) {
    for value in values {
        for _ in 0..rounds {
            *value = value.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *value ^= *value >> 16;
        }
    }
}

fn result(
    backend: &str,
    output: Output,
    elements: u32,
    rounds: u32,
    start: Instant,
) -> Result<Value> {
    let mut bytes = Vec::with_capacity(output.values.len() * 4);
    output
        .values
        .into_iter()
        .for_each(|value| bytes.extend_from_slice(&value.to_le_bytes()));
    let digest = Id::derive(
        IdKind::Content,
        "c9-world-compute-output",
        1,
        &Value::Bytes(bytes),
    )
    .map_err(Error::external)?;
    Ok(Value::Map(vec![
        (Value::text("backend"), Value::text(backend)),
        (Value::text("device"), Value::text(output.device)),
        (Value::text("elements"), Value::from(elements)),
        (Value::text("rounds"), Value::from(rounds)),
        (Value::text("digest"), digest.value()),
        (
            Value::text("duration_us"),
            Value::from(start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64),
        ),
    ]))
}
