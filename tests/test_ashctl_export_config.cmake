set(expected "ashcfg1_eyJydiI6InJ2LmV4YW1wbGUuY29tOjQ0MjAwIiwicmVsYXkiOiJyZWxheS5leGFtcGxlLmNvbTo0NDIwMSIsImtleSI6Iit6QmxtczhFT1c2ajJBMUNkNnpoRmt1QXRlb2ZWSW0rOHloZGtzZjhNV1kiLCJhcGkiOiJodHRwczovL2FwaS5leGFtcGxlLmNvbTo4NDQzIn0")
execute_process(
  COMMAND "${ASH_CTL}" export-config
    --rv "rv.example.com:44200"
    --relay "relay.example.com:44201"
    --key "+zBlms8EOW6j2A1Cd6zhFkuAteofVIm+8yhdksf8MWY"
    --api "https://api.example.com:8443"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
string(STRIP "${output}" output)
if(NOT result EQUAL 0 OR NOT output STREQUAL expected)
  message(FATAL_ERROR "export-config mismatch: result=${result} output='${output}' error='${error}'")
endif()

execute_process(COMMAND "${ASH_CTL}" export-config --rv ""
                RESULT_VARIABLE empty_result OUTPUT_VARIABLE empty_output ERROR_VARIABLE empty_error)
string(STRIP "${empty_output}" empty_output)
if(NOT empty_result EQUAL 0 OR NOT empty_output STREQUAL "ashcfg1_eyJydiI6IiJ9")
  message(FATAL_ERROR "empty field did not encode as a clear: result=${empty_result} output='${empty_output}' error='${empty_error}'")
endif()

foreach(args IN ITEMS
    "export-config"
    "export-config;--rv"
    "export-config;--rv;a\"b.example.com"
    "export-config;--rv;rv.example.com:0"
    "export-config;--rv;rv.example.com;--rv;other.example.com"
    "export-config;--key;not-a-public-key"
    "export-config;--api;ftp://api.example.com"
    "export-config;--api;https://"
    "export-config;--api;https:///api"
    "export-config;--api;https://api.example.com:0"
    "export-config;--api;https://api.example.com:65536"
    "export-config;--api;https://user@api.example.com"
    "export-config;--api;https://api.example.com/#fragment"
    "export-config;--unknown;x")
  string(REPLACE ";" "|" printable "${args}")
  execute_process(COMMAND "${ASH_CTL}" ${args} RESULT_VARIABLE invalid_result
                  OUTPUT_VARIABLE invalid_output ERROR_VARIABLE invalid_error)
  if(invalid_result EQUAL 0)
    message(FATAL_ERROR "invalid CLI input unexpectedly succeeded: ${printable}")
  endif()
endforeach()

string(REPEAT "x" 264 too_long)
execute_process(COMMAND "${ASH_CTL}" export-config --rv "${too_long}"
                RESULT_VARIABLE long_result OUTPUT_VARIABLE long_output ERROR_VARIABLE long_error)
if(long_result EQUAL 0)
  message(FATAL_ERROR "overlong field unexpectedly succeeded")
endif()
