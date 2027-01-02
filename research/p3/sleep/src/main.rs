//! S8: looks every 5 s at the wall clock and at the steady one, as the product does to notice that the computer
//! slept (docs/SSH.md section 7.5), and says a line whenever they moved apart by more than a second or the look
//! came more than a second late. It ends after the minutes of its argument, 15 if there is none.

use std::time::{Duration, Instant, SystemTime};

const EVERY: Duration = Duration::from_secs(5);
/// What is worth a line. The product takes 15 s for sleep.
const NOTICED: f64 = 1.0;
const SLEPT: f64 = 15.0;

fn main() {
    let minutes = std::env::args()
        .nth(1)
        .and_then(|text| text.parse().ok())
        .unwrap_or(15);
    let end = SystemTime::now() + Duration::from_secs(minutes * 60);
    println!("looking for {minutes} minutes; let the computer sleep for one minute, and wake it");
    let (mut wall, mut steady) = (SystemTime::now(), Instant::now());
    while SystemTime::now() < end {
        std::thread::sleep(EVERY);
        let (wall_now, steady_now) = (SystemTime::now(), Instant::now());
        // Before 0: the wall clock was put back.
        let by_wall = match wall_now.duration_since(wall) {
            Ok(passed) => passed.as_secs_f64(),
            Err(error) => -error.duration().as_secs_f64(),
        };
        let by_steady = (steady_now - steady).as_secs_f64();
        (wall, steady) = (wall_now, steady_now);
        let apart = by_wall - by_steady;
        let late = by_steady - EVERY.as_secs_f64();
        if apart.abs() > NOTICED || late > NOTICED {
            let verdict = if apart.abs() > SLEPT || late > SLEPT {
                "the product says: it slept"
            } else {
                "the product says nothing"
            };
            println!("wall {by_wall:.1} s, steady {by_steady:.1} s: {verdict}");
        }
    }
    println!("done");
}
