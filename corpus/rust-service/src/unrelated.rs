pub fn square(x:i32)->i32 { x*x }
#[cfg(test)] mod tests { #[test] fn unrelated_square(){ assert_eq!(super::square(3),9); } #[test] fn unrelated_zero(){ assert_eq!(super::square(0),0); } }
