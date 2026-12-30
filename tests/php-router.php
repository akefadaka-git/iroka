<?php
declare(strict_types=1);
$path=parse_url($_SERVER['REQUEST_URI']??'/',PHP_URL_PATH)?:'/';
if(preg_match('#^/(?:v1|health)(?:/|$)#',$path)) { require dirname(__DIR__).'/api/index.php'; return true; }
return false;
