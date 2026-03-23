cmake_minimum_required(VERSION 3.16)
project(NAS LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(NAS_CORE_SOURCES
    NASHelper.cpp
    NasMobileIdentifier.cpp
    NASHelperS1AP.cpp
    NASHelperS1AP_AttachRequest.cpp
    NASHelperS1AP_AttachAccept.cpp
    NASHelperS1AP_AuthenticationRequest.cpp
    NASHelperS1AP_AuthenticationResponse.cpp
    NASHelperS1AP_ControlPlaneServiceRequest.cpp
    NASHelperS1AP_DetachAccept.cpp
    NASHelperS1AP_DetachRequest.cpp
    NASHelperS1AP_DownlinkNasTransport.cpp
    NASHelperS1AP_DownlinkGenericNasTransport.cpp
    NASHelperS1AP_EmmTransport.cpp
    NASHelperS1AP_EmmInformation.cpp
    NASHelperS1AP_GutiReallocationCommand.cpp
    NASHelperS1AP_IdentityRequest.cpp
    NASHelperS1AP_IdentityResponse.cpp
    NASHelperS1AP_SecurityModeCommand.cpp
    NASHelperS1AP_SecurityModeComplete.cpp
    NASHelperS1AP_ServiceAccept.cpp
    NASHelperS1AP_TrackingAreaUpdateRequest.cpp
    NASHelperS1AP_TrackingAreaUpdateAccept.cpp
    NASHelperS1AP_RewriteIdentities.cpp
    NASHelperS1AP_MobileIdentifiers.cpp
    NASHelperNGAP.cpp
    NASHelperNGAP_RegistrationRequest.cpp
    NASHelperNGAP_RegistrationAccept.cpp
    NASHelperNGAP_UlNasTransport.cpp
    NASHelperNGAP_DlNasTransport.cpp
    NASHelperNGAP_DeregistrationRequest.cpp
    NASHelperNGAP_ServiceRequest.cpp
    NASHelperNGAP_ServiceAccept.cpp
    NASHelperNGAP_IdentityRequest.cpp
    NASHelperNGAP_IdentityResponse.cpp
    NASHelperNGAP_SecurityModeCommand.cpp
    NASHelperNGAP_SecurityModeComplete.cpp
    NASHelperNGAP_AuthenticationRequest.cpp
    NASHelperNGAP_AuthenticationResponse.cpp
    NASHelperNGAP_RewriteIdentities.cpp
    NASHelperNGAP_MobileIdentifiers.cpp
)

add_library(nas_core STATIC ${NAS_CORE_SOURCES})
target_include_directories(nas_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(nas_app main.cpp)
target_link_libraries(nas_app PRIVATE nas_core)

add_executable(nas_mobile_identifier_tests
    tests/nas_mobile_identifier_tests.cpp
)
target_link_libraries(nas_mobile_identifier_tests PRIVATE nas_core)

enable_testing()
add_test(NAME nas_mobile_identifier_tests COMMAND nas_mobile_identifier_tests)

add_custom_command(TARGET nas_app POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/nas_ngap.txt"
        "$<TARGET_FILE_DIR:nas_app>/nas_ngap.txt"
    COMMAND ${CMAKE_COMMAND} -E copy
        "${CMAKE_CURRENT_SOURCE_DIR}/nas_s1ap.txt"
        "$<TARGET_FILE_DIR:nas_app>/nas_s1ap.txt"
    COMMENT "Copy sample hex files next to nas_app"
)

add_custom_command(TARGET nas_mobile_identifier_tests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/nas_ngap.txt"
        "$<TARGET_FILE_DIR:nas_mobile_identifier_tests>/nas_ngap.txt"
    COMMAND ${CMAKE_COMMAND} -E copy
        "${CMAKE_CURRENT_SOURCE_DIR}/nas_s1ap.txt"
        "$<TARGET_FILE_DIR:nas_mobile_identifier_tests>/nas_s1ap.txt"
    COMMENT "Copy sample hex files next to nas_mobile_identifier_tests"
)
