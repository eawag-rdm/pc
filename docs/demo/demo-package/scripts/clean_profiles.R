# Clean raw CTD profiles
library(readr)
raw <- read_csv("data/raw/ctd_2024.csv")
write_csv(raw[raw$depth_m >= 0, ], "profiles_2024.csv")
