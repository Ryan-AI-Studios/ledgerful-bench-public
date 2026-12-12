pub fn double_next(x:i32)->i32 { crate::alpha::add_one(x) * 2 }
#[cfg(test)] mod tests { #[test] fn beta_cross_dependency(){ assert_eq!(super::double_next(4),10); } #[test] fn beta_zero(){ assert_eq!(super::double_next(0),2); } }
// cochange 0
// cochange 1
// cochange 2
// cochange 3
// cochange 4
// cochange 5
// cochange 6
// cochange 7
// cochange 8
// cochange 9
// cochange 10
// cochange 11
// cochange 12
// cochange 13
