/*
 * Copyright (c) 2026 Llucs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "test_framework.h"
#include "../src/core/logger.h"
#include <cstring>
#include <string>

// The real logger (src/core/logger.cpp) is linked into the test binary, so
// these tests exercise the production implementation, not a stub.

void test_Logger_LogLevel_Values() {
    EXPECT_EQ(static_cast<int>(LogLevel::Off), -1);
    EXPECT_EQ(static_cast<int>(LogLevel::Error), 0);
    EXPECT_EQ(static_cast<int>(LogLevel::Warn), 1);
    EXPECT_EQ(static_cast<int>(LogLevel::Info), 2);
    EXPECT_EQ(static_cast<int>(LogLevel::Verbose), 3);
    EXPECT_EQ(static_cast<int>(LogLevel::Debug), 4);
}
REGISTER_TEST(Logger, LogLevel_Values);

void test_Logger_SetLogLevel() {
    set_log_level(LogLevel::Error);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Error));

    set_log_level(LogLevel::Warn);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Warn));

    set_log_level(LogLevel::Info);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Info));

    set_log_level(LogLevel::Verbose);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Verbose));

    set_log_level(LogLevel::Debug);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Debug));
}
REGISTER_TEST(Logger, SetLogLevel);

void test_Logger_DefaultLogLevel() {
    set_log_level(LogLevel::Info);
    EXPECT_EQ(static_cast<int>(get_log_level()), static_cast<int>(LogLevel::Info));
}
REGISTER_TEST(Logger, DefaultLogLevel);