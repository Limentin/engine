<?php
// Says what a script gets to know, and does what the query asks for.
header('X-Php: 1');
$names = [
  'SCRIPT_FILENAME', 'SCRIPT_NAME', 'PATH_INFO', 'QUERY_STRING', 'REQUEST_URI', 'DOCUMENT_URI',
  'DOCUMENT_ROOT', 'REQUEST_METHOD', 'SERVER_PROTOCOL', 'GATEWAY_INTERFACE', 'CONTENT_TYPE',
  'CONTENT_LENGTH', 'REMOTE_ADDR', 'HTTPS', 'REQUEST_SCHEME', 'SERVER_NAME', 'HTTP_HOST',
  'HTTP_X_A', 'HTTP_PROXY', 'HTTP_ACCEPT_ENCODING', 'APP_ENV', 'REDIRECT_STATUS',
];
foreach ($names as $name) {
  echo $name, ' = ', $_SERVER[$name] ?? '(none)', "\n";
}
echo 'body = ', file_get_contents('php://input'), "\n";
if (isset($_GET['status'])) {
  http_response_code((int) $_GET['status']);
}
if (isset($_GET['to'])) {
  header('Location: ' . $_GET['to']);
}
if (isset($_GET['cookie'])) {
  setcookie('id', bin2hex(random_bytes(4)), 0, '/', '', false, true);
}
if (isset($_GET['file'])) {
  header('X-Accel-Redirect: /private/' . $_GET['file']);
}
if (isset($_GET['long'])) {
  echo str_repeat("0123456789abcdef\n", (int) $_GET['long']);
}
