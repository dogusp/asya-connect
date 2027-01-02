//! One line for each question, and what they come to.

use windows_lock::win::Result;

#[derive(Default)]
pub struct Report {
    wrong: u32,
    open: u32,
}

impl Report {
    /// Something the product rests on: `true` is as designed. A call that failed is no answer.
    pub fn check(&mut self, question: &str, result: Result<(bool, String)>) -> bool {
        match result {
            Ok((true, text)) => {
                println!("  yes | {question} | {text}");
                true
            }
            Ok((false, text)) => {
                self.wrong += 1;
                println!("  NO  | {question} | {text}");
                false
            }
            Err(failure) => {
                self.not_measured(question, &failure.to_string());
                false
            }
        }
    }

    /// Something that is only to be known.
    pub fn tell(&self, question: &str, text: &str) {
        println!("  --  | {question} | {text}");
    }

    pub fn not_measured(&mut self, question: &str, why: &str) {
        self.open += 1;
        println!("  ?   | {question} | not measured: {why}");
    }

    /// The last line, and the exit code: 0 as designed, 1 not, 2 could not be measured.
    pub fn end(&self) -> u8 {
        let (wrong, open) = (self.wrong, self.open);
        if wrong > 0 {
            println!("\nRESULT: NOT as designed in {wrong} points ({open} more not measured)");
            1
        } else if open > 0 {
            println!("\nRESULT: nothing against the design, but {open} points were not measured");
            2
        } else {
            println!("\nRESULT: as designed");
            0
        }
    }
}
