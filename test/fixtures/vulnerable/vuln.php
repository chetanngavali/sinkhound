<?php
$page = $_GET['page'];
include($page . '.php');
echo "Hello " . $_GET['name'];
system("ls " . $_POST['dir']);
?>
